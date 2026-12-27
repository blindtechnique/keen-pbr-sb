#pragma once

#include "../firewall/firewall_runtime.hpp"
#include "runtime_resolver_generation_snapshot.hpp"

#include <utility>

namespace keen_pbr3 {

// Only an ordinary save can reuse a *committed* resolver. Bootstrap and
// rebased edits always need a complete generation, even for one changed rule.
struct RuleEditAdmission {
    bool staged_save;
    bool rebase;
    bool bootstrap;

    const ResolverGenerationSnapshot* base(const ResolverGenerationSnapshot* last) const {
        return staged_save && !rebase && !bootstrap ? last : nullptr;
    }
};

// Private to a candidate. Never change the rollback policy, publish here or
// give a rejected fast path ownership of the fallback generator's inputs.
struct RuntimeRuleEditPlan {
    std::shared_ptr<const ResolverGenerationSnapshot> resolver;
    FirewallApplyMode mode;
    bool verify_unchanged_dns;
};

template<class BuildResolver>
RuntimeRuleEditPlan plan_rule_edit_generation(
    RuntimeResolverGenerationInput&& input,
    const ResolverGenerationSnapshot* eligible_base,
    const FirewallConfigApplyPolicy& policy,
    bool has_staged_draft,
    bool has_applied_fingerprints,
    BuildResolver&& build) {
    if (eligible_base && policy.mode == FirewallApplyMode::PreserveSets &&
        !policy.force_clear_dynamic_sets) {
        auto reused = try_take_rule_edit_generation(*eligible_base, input, has_staged_draft);
        if (reused) {
            // The backend subsequently verifies pinned files and live sets.
            return {std::make_shared<const ResolverGenerationSnapshot>(std::move(*reused)),
                    has_applied_fingerprints ? FirewallApplyMode::RulesOnly : policy.mode,
                    true};
        }
    }
    return {std::make_shared<const ResolverGenerationSnapshot>(build(std::move(input))),
            policy.mode, false};
}

} // namespace keen_pbr3
