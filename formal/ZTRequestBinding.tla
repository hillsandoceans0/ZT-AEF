---------------------- MODULE ZTRequestBinding ----------------------
(* Finite abstraction of request binding at the execution boundary.
   No cryptography, real clocks, networks, or implementation code is modeled. *)
EXTENDS Naturals, FiniteSets
CONSTANTS
  Principals, Actions, Resources, Recipients, Parameters, Contexts,
  Nonces, Expiries, PolicyVersions, BasePrincipal, BaseAction,
  BaseResource, BaseRecipient, BaseParameters, BaseContext, BaseNonce,
  BaseExpiry, BasePolicyVersion, AlternateResource, AlternateRecipient,
  AllowedResources, AllowedRecipients, AllPredicatesPass, Mode
Predicates == {"ID","POP","ATT","FRESH","POLICY","AUDIENCE","GATEWAY","RISK_OK"}
AllPredicatesTrue == AllPredicatesPass
NoRequest == [principal |-> "none", action |-> "none", resource |-> "none",
              recipient |-> "none", parameters |-> "none", context |-> "none",
              nonce |-> "none", expiry |-> "none", policyVersion |-> "none"]
Request(p,a,s,d,prm,ctx,n,exp,pv) ==
  [principal |-> p, action |-> a, resource |-> s, recipient |-> d,
   parameters |-> prm, context |-> ctx, nonce |-> n, expiry |-> exp,
   policyVersion |-> pv]
BaseRequest == Request(BasePrincipal,BaseAction,BaseResource,BaseRecipient,
                       BaseParameters,BaseContext,BaseNonce,BaseExpiry,
                       BasePolicyVersion)
VARIABLES phase, actualRequest, authorizedRequest, capabilityRequest,
          pepValidatedRequest, nonceUsed, revoked, executed, executionCount
vars == <<phase,actualRequest,authorizedRequest,capabilityRequest,
          pepValidatedRequest,nonceUsed,revoked,executed,executionCount>>
Init ==
  /\ phase = "READY" /\ actualRequest = BaseRequest
  /\ authorizedRequest = NoRequest /\ capabilityRequest = NoRequest
  /\ pepValidatedRequest = NoRequest /\ nonceUsed = {}
  /\ revoked = FALSE /\ executed = FALSE /\ executionCount = 0
Authorize ==
  /\ phase = "READY" /\ AllPredicatesTrue
  /\ actualRequest.resource \in AllowedResources
  /\ actualRequest.recipient \in AllowedRecipients
  /\ authorizedRequest' = actualRequest /\ phase' = "AUTHORIZED"
  /\ UNCHANGED <<actualRequest,capabilityRequest,pepValidatedRequest,
                 nonceUsed,revoked,executed,executionCount>>
IssueCapability ==
  /\ phase = "AUTHORIZED"
  /\ capabilityRequest' = authorizedRequest /\ phase' = "CAPABILITY"
  /\ UNCHANGED <<actualRequest,authorizedRequest,pepValidatedRequest,
                 nonceUsed,revoked,executed,executionCount>>
MutateRecipientBeforeGateway ==
  /\ phase = "CAPABILITY" /\ AlternateRecipient \in Recipients
  /\ AlternateRecipient # actualRequest.recipient
  /\ actualRequest' = [actualRequest EXCEPT !.recipient = AlternateRecipient]
  /\ UNCHANGED <<phase,authorizedRequest,capabilityRequest,pepValidatedRequest,
                 nonceUsed,revoked,executed,executionCount>>
MutateResourceBeforeGateway ==
  /\ phase = "CAPABILITY" /\ AlternateResource \in Resources
  /\ AlternateResource # actualRequest.resource
  /\ actualRequest' = [actualRequest EXCEPT !.resource = AlternateResource]
  /\ UNCHANGED <<phase,authorizedRequest,capabilityRequest,pepValidatedRequest,
                 nonceUsed,revoked,executed,executionCount>>
GatewayValidate ==
  /\ phase = "CAPABILITY" /\ ~revoked
  /\ capabilityRequest = authorizedRequest /\ actualRequest = authorizedRequest
  /\ actualRequest.nonce \notin nonceUsed
  /\ pepValidatedRequest' = actualRequest /\ phase' = "VALIDATED"
  /\ UNCHANGED <<actualRequest,authorizedRequest,capabilityRequest,
                 nonceUsed,revoked,executed,executionCount>>
MutateRecipientAfterGateway ==
  /\ phase = "VALIDATED" /\ AlternateRecipient \in Recipients
  /\ AlternateRecipient # actualRequest.recipient
  /\ actualRequest' = [actualRequest EXCEPT !.recipient = AlternateRecipient]
  /\ UNCHANGED <<phase,authorizedRequest,capabilityRequest,pepValidatedRequest,
                 nonceUsed,revoked,executed,executionCount>>
MutateResourceAfterGateway ==
  /\ phase = "VALIDATED" /\ AlternateResource \in Resources
  /\ AlternateResource # actualRequest.resource
  /\ actualRequest' = [actualRequest EXCEPT !.resource = AlternateResource]
  /\ UNCHANGED <<phase,authorizedRequest,capabilityRequest,pepValidatedRequest,
                 nonceUsed,revoked,executed,executionCount>>
Revoke ==
  /\ ~revoked /\ revoked' = TRUE
  /\ UNCHANGED <<phase,actualRequest,authorizedRequest,capabilityRequest,
                 pepValidatedRequest,nonceUsed,executed,executionCount>>
ExecuteAtGateway ==
  /\ Mode = "secure" /\ phase = "VALIDATED" /\ ~revoked
  /\ actualRequest = authorizedRequest
  /\ actualRequest = capabilityRequest /\ actualRequest = pepValidatedRequest
  /\ actualRequest.nonce \notin nonceUsed
  /\ executed' = TRUE /\ executionCount' = executionCount + 1
  /\ nonceUsed' = nonceUsed \cup {actualRequest.nonce}
  /\ phase' = "EXECUTED"
  /\ UNCHANGED <<actualRequest,authorizedRequest,capabilityRequest,
                 pepValidatedRequest,revoked>>
ExecuteBypassingGateway ==
  (* Deliberately vulnerable negative-control transition. *)
  /\ Mode = "bypass" /\ phase = "CAPABILITY" /\ ~revoked
  /\ capabilityRequest = authorizedRequest /\ actualRequest = capabilityRequest
  /\ actualRequest.nonce \notin nonceUsed
  /\ executed' = TRUE /\ executionCount' = executionCount + 1
  /\ nonceUsed' = nonceUsed \cup {actualRequest.nonce}
  /\ phase' = "EXECUTED"
  /\ UNCHANGED <<actualRequest,authorizedRequest,capabilityRequest,
                 pepValidatedRequest,revoked>>
Next ==
  \/ Authorize \/ IssueCapability \/ MutateRecipientBeforeGateway
  \/ MutateResourceBeforeGateway \/ GatewayValidate
  \/ MutateRecipientAfterGateway \/ MutateResourceAfterGateway
  \/ Revoke \/ ExecuteAtGateway \/ ExecuteBypassingGateway
Spec == Init /\ [][Next]_vars
TypeOK ==
  /\ phase \in {"READY","AUTHORIZED","CAPABILITY","VALIDATED","EXECUTED"}
  /\ revoked \in BOOLEAN /\ executed \in BOOLEAN
  /\ executionCount \in Nat /\ nonceUsed \subseteq Nonces
ExecutionMatchesAuthorizedRequest ==
  executed =>
    /\ actualRequest = authorizedRequest
    /\ capabilityRequest = authorizedRequest
    /\ pepValidatedRequest = authorizedRequest
ExecutionRequiresGatewayValidation == executed => pepValidatedRequest = authorizedRequest
AtMostOneExecution == executionCount <= 1
=============================================================================
