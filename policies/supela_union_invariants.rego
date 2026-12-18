package supela.union.invariants

default allow := false

valid_triggers := {"EV-FS", "EV-GIT", "EV-CI", "EV-AUDIT"}
ai_roles := {"ai", "llm", "agent", "bot", "model"}

deny contains "PI0_ACTIVE_OPERATIONAL_DENY" if {
    input.pi0_active == true
}

deny contains "PROBE_NOT_CONCORDANT_ZERO_VIDE_NE_ZERO_VERT" if {
    input.probe_exit_code != 0
}

deny contains "INVALID_TRIGGER_CIRCULAR_FORBIDDEN" if {
    not input.trigger in valid_triggers
}

deny contains "AI_FORBIDDEN_AS_GOVERNANCE_ISSUER" if {
    lower(input.issuer_role) in ai_roles
}

deny contains "AI_FORBIDDEN_AS_GOVERNANCE_VERIFIER" if {
    lower(input.verifier_role) in ai_roles
}

deny contains "SELF_CERTIFICATION_FORBIDDEN" if {
    input.issuer_id == input.verifier_id
}

deny contains "AUTHORITY_AMPLIFICATION_FORBIDDEN" if {
    input.authority_level > input.proof_level
}

deny contains "AUTHORITY_AMPLIFICATION_OVER_PREREQ" if {
    input.authority_level > input.min_prereq_authority
}

deny contains "FOUNDATION_SEAL_MUTATION_FORBIDDEN" if {
    input.mutates_foundation == true
}

deny contains "P02_GRANT_MISSING_OR_INVALID" if {
    input.grant_valid != true
}

deny contains "P02_GRANT_EXPIRED" if {
    input.now_utc >= input.grant_expires_at_utc
}

deny contains "P02_CLOCK_ROLLBACK_DETECTED" if {
    input.now_utc < input.max_seen_ts_utc
}

deny contains "P04_LOCAL_TO_GLOBAL_ESCALATION_FORBIDDEN" if {
    startswith(input.grant_scope, "local:")
    startswith(input.action_scope, "global:")
}

deny contains "P04_INSUFFICIENT_RIGHTS" if {
    some r in input.required_rights
    not r in input.grant_rights
}

deny contains "P06_UNAUTHORIZED_TARGET_SYSTEM" if {
    not input.target_system in input.allowed_systems
}

deny contains "INTERACTION_PRINCIPLES_SEAL_DRIFT" if {
    input.observed_principles_seal != input.expected_principles_seal
}

allow if {
    count(deny) == 0
    input.human_arbitration_required == true
    input.establishes_truth == false
    input.self_certification_forbidden == true
}
