// Default domain-agnostic Cedar authorization policy for glossary-labs.
//
// Evaluated inside `glossary_core` on every state-mutating command and read tier check,
// and proven equivalent to `spec/glossary_core.qnt` + `spec/glossary_invariants.qnt`.

// 1. Revoked principals are unconditionally denied on all writes and reads.
forbid (
    principal,
    action,
    resource
)
when {
    context.principal_revoked == true
};

// 2. Draft proposal, review submission, and draft resubmission:
//    human stewards, AI agents, and deterministic system sync actors.
permit (
    principal,
    action in [
        Action::"ProposeDraft",
        Action::"RequestReview",
        Action::"ResubmitDraft"
    ],
    resource
)
when {
    (principal.role == "Steward" && principal.is_human == true) ||
    principal.role == "RegulatedAgent" ||
    principal.role == "AnalystAgent" ||
    principal.role == "System"
};

// 3. Deterministic code-anchored sync and warehouse schema diffs:
//    system principal only.
permit (
    principal,
    action in [
        Action::"ProposeSourceAnchored",
        Action::"ApplySchemaDiff"
    ],
    resource
)
when {
    principal.role == "System"
};

// 4. Certification and governed version lifecycle transitions:
//    human stewards only (AI agents, system sync, and admins never certify).
permit (
    principal,
    action in [
        Action::"SignCertification",
        Action::"RejectVersion",
        Action::"RequestChanges",
        Action::"DeprecateVersion",
        Action::"ReinstateVersion"
    ],
    resource
)
when {
    principal.role == "Steward" && principal.is_human == true
};

// 5. Two-person scoped crypto-erasure and tenant policy administration:
//    human tenant admins only.
permit (
    principal,
    action in [
        Action::"ApproveTermErasure",
        Action::"ApproveSourceErasure",
        Action::"RevokePrincipal",
        Action::"SetAnalystDraftPolicy",
        Action::"ActivatePolicyBundle"
    ],
    resource
)
when {
    principal.role == "Admin" && principal.is_human == true
};

// 6. Read tier gating (`serve_term` / `lookup_term` / `ground_question`):
//    - Certified terms (tier_rank >= 3) are readable by all unrevoked principals.
permit (
    principal,
    action == Action::"ReadTerm",
    resource
)
when {
    resource.tier_rank >= 3
};

//    - Source-Anchored terms (tier_rank >= 2) are readable by analyst agents,
//      stewards, admins, and system actors (never regulated agents).
permit (
    principal,
    action == Action::"ReadTerm",
    resource
)
when {
    resource.tier_rank >= 2 &&
    (principal.role == "AnalystAgent" ||
     principal.role == "Steward" ||
     principal.role == "Admin" ||
     principal.role == "System")
};

//    - Draft terms (tier_rank >= 1) are readable by stewards, admins, system actors,
//      and analyst agents only when `analyst_allows_draft` is enabled.
permit (
    principal,
    action == Action::"ReadTerm",
    resource
)
when {
    resource.tier_rank >= 1 &&
    (principal.role == "Steward" ||
     principal.role == "Admin" ||
     principal.role == "System" ||
     (principal.role == "AnalystAgent" && context.analyst_allows_draft == true))
};
