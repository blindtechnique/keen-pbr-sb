#include <doctest/doctest.h>

#include "daemon/runtime_firewall_operation_owner.hpp"
#include "daemon/runtime_firewall_core_publication.hpp"
#include "daemon/runtime_firewall_publication_tail_progress.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace keen_pbr3;

namespace {

struct TestConfigTransactionProbe final {
    std::uint64_t operation_serial{0U};
};

struct TestDomainState final : RuntimeFirewallOperationDomainState {
    std::shared_ptr<TestConfigTransactionProbe> config_transaction;
    ConfigTerminalOperationIdentity config_identity;
    RuntimeFirewallCorePublication core_publication;
    RuntimeFirewallPublicationTailProgress publication_tail;
};

struct NothrowPreownedContinuationProbe final {
    void operator()(
        RuntimeFirewallLifecycleTerminal,
        RuntimeFirewallOperationOwner::MutationLeasePtr) noexcept {}
};

struct ThrowingPreownedContinuationProbe final {
    void operator()(
        RuntimeFirewallLifecycleTerminal,
        RuntimeFirewallOperationOwner::MutationLeasePtr) {}
};

static_assert(std::is_constructible_v<
              RuntimeFirewallOperationOwner::
                  PreownedTerminalContinuation,
              NothrowPreownedContinuationProbe>);
static_assert(!std::is_constructible_v<
              RuntimeFirewallOperationOwner::
                  PreownedTerminalContinuation,
              ThrowingPreownedContinuationProbe>);

struct OwnerHarness final {
    struct Timer final {
        int id{0};
        std::chrono::milliseconds delay{0};
        std::function<void()> callback;
        std::string label;
        bool cancelled{false};
    };

    RuntimeFirewallRetryCoordinator coordinator;
    std::vector<Timer> timers;
    int next_timer_id{10};
    bool reject_control_post{false};
    bool throw_control_post{false};
    bool throw_oneshot_schedule{false};
    std::size_t throw_oneshot_schedule_count{0U};
    bool reject_oneshot_schedule{false};
    bool run_oneshot_inline{false};
    bool throw_repeating_schedule{false};
    bool throw_domain_state_once{false};
    bool throw_dispatch_attempt{false};
    bool capture_retained_mutation_lease{false};
    bool promote_successor_during_drain{false};
    RuntimeFirewallOperationContext::SuccessorMode
        promotion_successor_mode{
            RuntimeFirewallOperationContext::SuccessorMode::
                reschedule_retry};
    std::uint64_t promotion_runtime_generation{77U};
    OwnedSnatRecovery promotion_snat_recovery;
    PreparedNativeVpnCatalogPtr promotion_prepared_catalog;
    bool promotion_schedule_catalog_refresh{false};
    bool promotion_retained{false};
    bool launch_promoted_successor{true};
    bool promotion_eager_launch_result{true};
    bool retry_first_terminal_drain{false};
    bool drained_transport_exhausted{false};
    bool settle_transport_exhaustion{false};
    bool detach_restart_transport_recovery{false};
    bool detached_restart_recovery{false};
    bool detached_restart_launch_result{false};
    bool finalize_stop_cleanup_on_drain{false};
    bool stop_cleanup_drained_with_shutdown{false};
    bool stop_cleanup_result_verified{false};
    bool runtime_current{true};
    bool urltest_recovery_waiting{false};
    int control_posts{0};
    int oneshot_schedule_calls{0};
    int drain_calls{0};
    int dispatch_calls{0};
    OwnedSnatRecovery dispatched_recovery;
    PreparedNativeVpnCatalogPtr dispatched_catalog;
    RuntimeFirewallOperationClaim dispatched_claim;
    RuntimeFirewallLifecycleKind dispatched_lifecycle_kind{
        RuntimeFirewallLifecycleKind::background};
    bool dispatched_schedule_catalog_refresh{true};
    RuntimeFirewallOperationOwner::MutationLeasePtr
        returned_mutation_lease;
    std::optional<RuntimeFirewallOperationCompletion>
        drained_coordinator_completion;
    std::optional<RuntimeFirewallLifecycleTerminal>
        settled_transport_terminal;
    std::shared_ptr<RuntimeFirewallOperationOwner> owner;

    void create_owner() {
        RuntimeFirewallOperationOwner::Callbacks callbacks;
        callbacks.create_domain_state = [this] {
            if (throw_domain_state_once) {
                throw_domain_state_once = false;
                throw std::runtime_error{
                    "domain state allocation failed"};
            }
            return std::make_shared<TestDomainState>();
        };
        callbacks.post_control =
            [this](std::function<void()> callback, std::string) {
                ++control_posts;
                if (throw_control_post) {
                    throw std::runtime_error{"control post failed"};
                }
                if (reject_control_post) return false;
                callback();
                return true;
            };
        callbacks.schedule_oneshot =
            [this](std::chrono::milliseconds delay,
                   std::function<void()> callback,
                   std::string label) {
                ++oneshot_schedule_calls;
                if (run_oneshot_inline) callback();
                if (throw_oneshot_schedule_count > 0U) {
                    --throw_oneshot_schedule_count;
                    throw std::runtime_error{"oneshot schedule failed"};
                }
                if (throw_oneshot_schedule) {
                    throw std::runtime_error{"oneshot schedule failed"};
                }
                if (reject_oneshot_schedule) return -1;
                const int id = next_timer_id++;
                timers.push_back(Timer{
                    id,
                    delay,
                    std::move(callback),
                    std::move(label),
                    false});
                return id;
            };
        callbacks.schedule_repeating =
            [this](std::chrono::milliseconds delay,
                   std::function<void()> callback,
                   std::string label) {
                if (throw_repeating_schedule) {
                    throw std::runtime_error{
                        "repeating watchdog schedule failed"};
                }
                const int id = next_timer_id++;
                timers.push_back(Timer{
                    id,
                    delay,
                    std::move(callback),
                    std::move(label),
                    false});
                return id;
            };
        callbacks.cancel_scheduled = [this](int id) {
            for (auto& timer : timers) {
                if (timer.id == id) timer.cancelled = true;
            }
        };
        callbacks.runtime_is_current = [this](
            std::uint64_t generation,
            RuntimeFirewallLifecycleKind) {
            return runtime_current && generation == 77U;
        };
        callbacks.urltest_waiting = [this](std::uint64_t generation) {
            return urltest_recovery_waiting && generation == 77U;
        };
        callbacks.dispatch_attempt =
            [this](RuntimeFirewallOperationOwner::ContextPtr context,
                   RuntimeFirewallOperationClaim claim,
                   OwnedSnatRecovery recovery,
                   PreparedNativeVpnCatalogPtr catalog,
                   bool schedule_catalog_refresh) {
                ++dispatch_calls;
                dispatched_lifecycle_kind = context->lifecycle_kind;
                dispatched_claim = claim;
                dispatched_recovery = std::move(recovery);
                dispatched_catalog = std::move(catalog);
                dispatched_schedule_catalog_refresh =
                    schedule_catalog_refresh;
                if (throw_dispatch_attempt) {
                    throw std::runtime_error{"dispatch attempt failed"};
                }
            };
        callbacks.drain_terminal =
            [this](RuntimeFirewallOperationOwner::ContextPtr context,
                   bool shutdown) {
                ++drain_calls;
                drained_transport_exhausted =
                    drained_transport_exhausted ||
                    context->foreground_transport_exhausted;
                auto drain = context->terminal_owner->try_begin_drain();
                if (!drain) return;
                if (retry_first_terminal_drain && drain_calls == 1) {
                    drain->retry();
                    return;
                }
                if (finalize_stop_cleanup_on_drain &&
                    context->lifecycle_kind ==
                        RuntimeFirewallLifecycleKind::stop_cleanup) {
                    stop_cleanup_drained_with_shutdown = shutdown;
                    if (drain->kind() !=
                        RuntimeFirewallDelayedTerminalOwner::DrainKind::
                            worker) {
                        return;
                    }
                    const auto* worker = drain->worker_terminal();
                    if (!worker || !worker->result ||
                        !worker->result->stop_cleanup ||
                        !worker->running_claim.has_value() ||
                        !worker->mutation_lease ||
                        !worker->result->stop_cleanup->fully_verified()) {
                        return;
                    }
                    stop_cleanup_result_verified = true;
                    if (!drain->begin_worker_control(coordinator)) return;
                    if (!drain->publish_worker_control(
                            []() noexcept { return true; })) {
                        return;
                    }
                    if (!drain->complete_worker_control(
                            coordinator,
                            /*succeeded=*/true,
                            {})) {
                        return;
                    }
                    const auto* completion =
                        drain->worker_control_completion();
                    if (!completion || !completion->owned) return;
                    auto exact = drain->take_retained_mutation_lease();
                    if (!exact) return;
                    context->retained_mutation_lease = std::move(exact);
                    auto permit = owner->
                        prepare_preowned_continuation_finalization(context);
                    if (!permit.has_value()) return;
                    auto proof = drain->finish_worker_terminal();
                    if (!proof.has_value()) return;
                    RuntimeFirewallLifecycleTerminal terminal;
                    terminal.outcome =
                        RuntimeFirewallLifecycleOutcome::verified_success;
                    terminal.committed = true;
                    terminal.commit_ambiguous = false;
                    terminal.previous_generation_certainly_retained = false;
                    (void)owner->complete_preowned_continuation(
                        std::move(*permit),
                        std::move(*proof),
                        std::move(terminal));
                    return;
                }
                bool detached_restart_this_drain = false;
                if (capture_retained_mutation_lease) {
                    auto returned =
                        drain->take_retained_mutation_lease();
                    if (returned) {
                        returned_mutation_lease = std::move(returned);
                    }
                }
                if (drain->kind() ==
                    RuntimeFirewallDelayedTerminalOwner::DrainKind::
                        coordinator) {
                    if (const auto* terminal =
                            drain->coordinator_terminal()) {
                        drained_coordinator_completion = *terminal;
                        if (detach_restart_transport_recovery &&
                            context->foreground_transport_exhausted) {
                            detached_restart_recovery =
                                owner->retain_pending_successor(
                                    context,
                                    RuntimeFirewallOperationContext::
                                        SuccessorMode::defer_same_attempt,
                                    context->successor_attempt,
                                    context->successor_runtime_generation,
                                    terminal->snat_recovery,
                                    terminal->next_prepared_catalog,
                                    context
                                        ->successor_schedule_catalog_refresh,
                                    /*detach_foreground=*/true);
                            detached_restart_this_drain =
                                detached_restart_recovery;
                        }
                    }
                    if (settle_transport_exhaustion &&
                        context->foreground_transport_exhausted) {
                        context->retained_mutation_lease.reset();
                        RuntimeFirewallLifecycleTerminal terminal;
                        terminal.outcome =
                            RuntimeFirewallLifecycleOutcome::not_verified;
                        terminal.commit_ambiguous = false;
                        terminal.transient = true;
                        terminal.detail =
                            "foreground transport retry limit exhausted";
                        settled_transport_terminal = terminal;
                        (void)context->lifecycle_completion.settle(
                            std::move(terminal));
                    }
                    (void)drain->finish_coordinator_terminal();
                } else if (capture_retained_mutation_lease) {
                    (void)drain->finish_worker_terminal();
                }
                if (promote_successor_during_drain) {
                    promotion_retained =
                        owner->retain_pending_successor(
                            context,
                            promotion_successor_mode,
                            /*attempt=*/0U,
                            promotion_runtime_generation,
                            promotion_snat_recovery,
                            promotion_prepared_catalog,
                            promotion_schedule_catalog_refresh);
                }
                owner->cancel_completion_watchdog();
                owner->reset_if_active(context);
                if (detached_restart_this_drain) {
                    context->retained_mutation_lease.reset();
                    RuntimeFirewallLifecycleTerminal terminal;
                    terminal.outcome =
                        RuntimeFirewallLifecycleOutcome::not_verified;
                    terminal.commit_ambiguous = false;
                    terminal.transient = true;
                    terminal.detail =
                        "restart transport retry limit exhausted";
                    settled_transport_terminal = terminal;
                    (void)context->lifecycle_completion.settle(
                        std::move(terminal));
                    detached_restart_launch_result =
                        owner->launch_pending_successor();
                }
                if (promotion_retained &&
                    launch_promoted_successor) {
                    try {
                        promotion_eager_launch_result =
                            owner->launch_pending_successor();
                    } catch (...) {
                        promotion_eager_launch_result = false;
                    }
                }
            };
        callbacks.active_mutation_label = [] {
            return std::string{"test-writer"};
        };
        owner = std::make_shared<RuntimeFirewallOperationOwner>(
            coordinator, std::move(callbacks));
    }

    Timer& timer_with_label(const std::string& label) {
        for (auto& timer : timers) {
            if (timer.label == label) return timer;
        }
        throw std::runtime_error("timer not found: " + label);
    }
};

std::unique_ptr<RuntimeMutationAdmission::Lease> acquire_test_lease(
    RuntimeMutationAdmission& admission,
    const std::string& label = "preowned-firewall") {
    auto lease = admission.try_acquire(label);
    if (!lease) return {};
    return std::make_unique<RuntimeMutationAdmission::Lease>(
        std::move(*lease));
}

void check_config_generation_accepts_and_returns_exact_lease(
    RuntimeFirewallLifecycleKind lifecycle_kind) {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    const auto label = lifecycle_kind ==
            RuntimeFirewallLifecycleKind::config_candidate
        ? "config-candidate-terminal"
        : "config-rollback-terminal";
    auto lease = acquire_test_lease(admission, label);
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();
    const auto exact_transaction =
        std::make_shared<TestConfigTransactionProbe>();
    exact_transaction->operation_serial = 4107U;
    const ConfigTerminalOperationIdentity exact_identity{
        lifecycle_kind ==
                RuntimeFirewallLifecycleKind::config_candidate
            ? ConfigTerminalOperationKind::candidate
            : ConfigTerminalOperationKind::rollback,
        /*operation_serial=*/4107U,
        /*base_runtime_generation=*/76U,
        /*target_runtime_generation=*/77U};
    const auto exact_domain = std::make_shared<TestDomainState>();
    exact_domain->config_transaction = exact_transaction;
    exact_domain->config_identity = exact_identity;
    std::size_t continuation_calls{0U};
    bool owner_retired_before_continuation{false};
    std::optional<RuntimeFirewallLifecycleTerminal> returned_terminal;
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal terminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                ++continuation_calls;
                owner_retired_before_continuation =
                    !harness.owner->active_context() &&
                    !harness.owner->pending_successor();
                returned_terminal.emplace(std::move(terminal));
                returned_lease = std::move(exact);
            }};

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        exact_domain,
        admission,
        std::move(lease),
        {},
        lifecycle_kind,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    CHECK_FALSE(start.unaccepted_lease);
    CHECK_FALSE(start.unaccepted_continuation);
    const auto context = harness.owner->active_context();
    REQUIRE(context);
    CHECK(context->lifecycle_kind == lifecycle_kind);
    CHECK(harness.dispatched_lifecycle_kind == lifecycle_kind);
    CHECK_FALSE(context->lifecycle_completion);
    REQUIRE(context->preowned_terminal_continuation);
    REQUIRE(context->retained_mutation_lease);
    CHECK(context->retained_mutation_lease.get() == exact_lease);
    CHECK(context->retained_mutation_lease->token() == token);

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    harness.reject_control_post = true;
    context->terminal_owner->coordinator_terminal_sink()(
        std::move(completion));
    harness.reject_control_post = false;
    auto drain = context->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    auto permit = harness.owner->
        prepare_preowned_continuation_finalization(context);
    REQUIRE(permit.has_value());
    auto proof = drain->finish_coordinator_terminal();
    REQUIRE(proof.has_value());

    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome =
        RuntimeFirewallLifecycleOutcome::verified_success;
    terminal.committed = true;
    terminal.commit_ambiguous = false;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*permit),
        std::move(*proof),
        std::move(terminal)));

    CHECK(continuation_calls == 1U);
    CHECK(owner_retired_before_continuation);
    CHECK_FALSE(harness.owner->active_context());
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(harness.coordinator.retry_pending());
    REQUIRE(returned_terminal.has_value());
    CHECK(returned_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::verified_success);
    CHECK(returned_terminal->committed);
    CHECK_FALSE(returned_terminal->commit_ambiguous);
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(returned_lease->token() == token);
    CHECK(admission.owns(*returned_lease));
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

void check_config_generation_retry_keeps_exact_authority(
    RuntimeFirewallLifecycleKind lifecycle_kind) {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    const auto label = lifecycle_kind ==
            RuntimeFirewallLifecycleKind::config_candidate
        ? "config-candidate-retry"
        : "config-rollback-retry";
    auto lease = acquire_test_lease(admission, label);
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();
    const auto exact_transaction =
        std::make_shared<TestConfigTransactionProbe>();
    exact_transaction->operation_serial = 4207U;
    const ConfigTerminalOperationIdentity exact_identity{
        lifecycle_kind ==
                RuntimeFirewallLifecycleKind::config_candidate
            ? ConfigTerminalOperationKind::candidate
            : ConfigTerminalOperationKind::rollback,
        /*operation_serial=*/4207U,
        /*base_runtime_generation=*/76U,
        /*target_runtime_generation=*/77U};
    const auto exact_domain = std::make_shared<TestDomainState>();
    exact_domain->config_transaction = exact_transaction;
    exact_domain->config_identity = exact_identity;
    std::size_t continuation_calls{0U};
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                ++continuation_calls;
                returned_lease = std::move(exact);
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        exact_domain,
        admission,
        std::move(lease),
        {},
        lifecycle_kind,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    auto completed = harness.owner->active_context();
    REQUIRE(completed);
    CHECK(completed->domain_state == exact_domain);

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::
            reschedule_retry,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);

    const auto* pending = harness.owner->pending_successor_state();
    REQUIRE(pending != nullptr);
    CHECK(pending->domain_state == exact_domain);
    const auto pending_domain =
        std::dynamic_pointer_cast<TestDomainState>(
            pending->domain_state);
    REQUIRE(pending_domain);
    CHECK(pending_domain->config_transaction == exact_transaction);
    CHECK(pending_domain->config_identity == exact_identity);
    CHECK(pending->lifecycle_kind == lifecycle_kind);
    REQUIRE(pending->retained_mutation_lease);
    CHECK(pending->retained_mutation_lease.get() == exact_lease);
    CHECK(pending->retained_mutation_lease->token() == token);
    CHECK(pending->preowned_terminal_continuation);
    CHECK(continuation_calls == 0U);

    REQUIRE(harness.owner->launch_pending_successor());
    CHECK_FALSE(harness.owner->pending_successor());
    const auto retry_context = harness.owner->active_context();
    REQUIRE(retry_context);
    CHECK(retry_context->domain_state == exact_domain);
    const auto retry_domain =
        std::dynamic_pointer_cast<TestDomainState>(
            retry_context->domain_state);
    REQUIRE(retry_domain);
    CHECK(retry_domain->config_transaction == exact_transaction);
    CHECK(retry_domain->config_identity == exact_identity);
    CHECK(retry_context->lifecycle_kind == lifecycle_kind);
    CHECK_FALSE(retry_context->lifecycle_completion);
    REQUIRE(retry_context->preowned_terminal_continuation);
    REQUIRE(retry_context->retained_mutation_lease);
    CHECK(retry_context->retained_mutation_lease.get() == exact_lease);
    CHECK(retry_context->retained_mutation_lease->token() == token);
    const auto& retry_timer = harness.timer_with_label(
        "runtime-firewall-retry");
    CHECK(retry_timer.delay == std::chrono::milliseconds{100});
    REQUIRE(retry_timer.callback);
    retry_timer.callback();
    CHECK(harness.dispatch_calls == 2);
    CHECK(harness.dispatched_claim.attempt == 1U);
    CHECK(harness.dispatched_lifecycle_kind == lifecycle_kind);

    completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    harness.reject_control_post = true;
    retry_context->terminal_owner->coordinator_terminal_sink()(
        std::move(completion));
    harness.reject_control_post = false;
    auto drain = retry_context->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    auto permit = harness.owner->
        prepare_preowned_continuation_finalization(retry_context);
    REQUIRE(permit.has_value());
    auto proof = drain->finish_coordinator_terminal();
    REQUIRE(proof.has_value());
    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome =
        RuntimeFirewallLifecycleOutcome::verified_success;
    terminal.committed = true;
    terminal.commit_ambiguous = false;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*permit),
        std::move(*proof),
        std::move(terminal)));
    CHECK(continuation_calls == 1U);
    CHECK_FALSE(harness.owner->active_context());
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(harness.coordinator.retry_pending());
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(returned_lease->token() == token);
    CHECK(admission.owns(*returned_lease));
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("preowned point mutation wakes one waiting urltest recovery after lease release") {
    OwnerHarness harness;
    harness.urltest_recovery_waiting = true;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "background-point-mutation");
    REQUIRE(lease);
    bool continuation_called{false};
    bool lease_released_before_recovery{false};

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                continuation_called = true;
                exact.reset();
                lease_released_before_recovery =
                    !admission.active().has_value();
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::background_point_mutation,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto point_context = harness.owner->active_context();
    REQUIRE(point_context);
    harness.owner->schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {});
    CHECK(point_context->force_successor);
    for (const auto& timer : harness.timers) {
        CHECK(timer.label != "runtime-firewall-retry");
    }

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    harness.reject_control_post = true;
    point_context->terminal_owner->coordinator_terminal_sink()(
        std::move(completion));
    harness.reject_control_post = false;
    auto drain = point_context->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    auto permit = harness.owner->
        prepare_preowned_continuation_finalization(point_context);
    REQUIRE(permit.has_value());
    auto proof = drain->finish_coordinator_terminal();
    REQUIRE(proof.has_value());

    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome =
        RuntimeFirewallLifecycleOutcome::verified_success;
    terminal.committed = true;
    terminal.commit_ambiguous = false;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*permit),
        std::move(*proof),
        std::move(terminal)));

    CHECK(continuation_called);
    CHECK(lease_released_before_recovery);
    CHECK_FALSE(admission.active().has_value());
    const auto recovery_context = harness.owner->active_context();
    REQUIRE(recovery_context);
    CHECK(recovery_context->lifecycle_kind ==
          RuntimeFirewallLifecycleKind::background);
    CHECK(harness.coordinator.retry_pending());
    std::size_t active_retry_timers{0U};
    for (const auto& timer : harness.timers) {
        if (!timer.cancelled &&
            timer.label == "runtime-firewall-retry") {
            ++active_retry_timers;
        }
    }
    CHECK(active_retry_timers == 1U);
}

TEST_CASE("preowned urltest terminal hands a gated initial selector to durable recovery") {
    OwnerHarness harness;
    harness.urltest_recovery_waiting = true;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "urltest-selection-change");
    REQUIRE(lease);
    bool continuation_called{false};
    bool lease_released_before_recovery{false};

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                continuation_called = true;
                exact.reset();
                lease_released_before_recovery =
                    !admission.active().has_value();
                if (lease_released_before_recovery) {
                    harness.owner->defer(
                        /*attempt=*/0U,
                        /*runtime_generation=*/77U,
                        {},
                        /*schedule_catalog_refresh=*/false,
                        {});
                }
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::urltest_candidate,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto first_selector_context = harness.owner->active_context();
    REQUIRE(first_selector_context);

    // A second initial selector closes the shared gate while the first typed
    // URLTEST generation owns the writer. Its central refresh is coalesced
    // into that generation.
    harness.owner->schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {});
    CHECK(first_selector_context->force_successor);

    // The production URLTEST terminal deliberately cannot carry a generic
    // successor through its exact typed continuation. The waiting gate must
    // therefore be handed to the owner's durable queue after the lease is
    // returned, rather than depending on a re-entrant immediate wake.
    first_selector_context->successor_mode =
        RuntimeFirewallOperationContext::SuccessorMode::none;
    first_selector_context->force_successor = false;

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    harness.reject_control_post = true;
    first_selector_context->terminal_owner->coordinator_terminal_sink()(
        std::move(completion));
    harness.reject_control_post = false;
    auto drain =
        first_selector_context->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    auto permit = harness.owner->
        prepare_preowned_continuation_finalization(
            first_selector_context);
    REQUIRE(permit.has_value());
    auto proof = drain->finish_coordinator_terminal();
    REQUIRE(proof.has_value());

    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome =
        RuntimeFirewallLifecycleOutcome::verified_success;
    terminal.committed = true;
    terminal.commit_ambiguous = false;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*permit),
        std::move(*proof),
        std::move(terminal)));

    CHECK(continuation_called);
    CHECK(lease_released_before_recovery);
    CHECK_FALSE(admission.active().has_value());
    const auto recovery_context = harness.owner->active_context();
    REQUIRE(recovery_context);
    CHECK(recovery_context->lifecycle_kind ==
          RuntimeFirewallLifecycleKind::background);
    CHECK_FALSE(recovery_context->successor_schedule_catalog_refresh);
    CHECK_FALSE(recovery_context->force_successor);
    CHECK(harness.coordinator.retry_pending());
    std::size_t active_admission_retry_timers{0U};
    for (const auto& timer : harness.timers) {
        if (!timer.cancelled &&
            timer.label == "runtime-firewall-admission-retry") {
            ++active_admission_retry_timers;
        }
    }
    CHECK(active_admission_retry_timers == 1U);
}

TEST_CASE("owned conntrack cleanup remainder cannot expand exact authority") {
    const OwnedConntrackCleanupRetry retry{
        OwnedConntrackCleanupSnapshot{
            /*runtime_generation=*/17U,
            /*owned_mask=*/0x00ff0000U,
            /*marks=*/{0x00010000U, 0x00020000U},
            /*priority_marks=*/{0x00010000U},
            /*ipv6_enabled=*/true},
        /*ordered_marks=*/{0x00020000U, 0x00030000U},
        /*no_progress_attempt=*/1U};

    const auto remainder =
        owned_conntrack_cleanup_retry_remainder(retry);

    CHECK(remainder.runtime_generation == 17U);
    CHECK(remainder.owned_mask == 0x00ff0000U);
    CHECK(remainder.marks ==
          std::set<std::uint32_t>{0x00020000U});
    CHECK(remainder.priority_marks.empty());
    CHECK(remainder.ipv6_enabled);
}

TEST_CASE("runtime firewall operation owner coordinator hands off exact immediate attempt") {
    RuntimeFirewallRetryCoordinator coordinator;
    RuntimeFirewallOperationClaim queued_claim;
    OwnedSnatRecovery queued_recovery;
    PreparedNativeVpnCatalogPtr queued_catalog;
    RuntimeFirewallOperationCompletion retained_terminal;
    auto catalog = std::make_shared<PreparedNativeVpnCatalog>();
    catalog->runtime_generation = 77U;
    catalog->schedule_catalog_refresh = false;
    OwnedSnatRecovery recovery;
    recovery.requested = true;
    recovery.missing_observed = true;
    recovery.cleanup_snapshot = OwnedConntrackCleanupSnapshot{
        77U, 0x00ffU, {0x0101U}, {0x0101U}, false};

    const auto disposition = coordinator
        .start_immediate_operation_with_prepared_catalog_and_terminal(
            /*attempt=*/0U,
            /*runtime_generation=*/77U,
            recovery,
            catalog,
            [](std::uint64_t generation) {
                return generation == 77U;
            },
            [&](RuntimeFirewallOperationClaim claim,
                OwnedSnatRecovery exact_recovery,
                PreparedNativeVpnCatalogPtr exact_catalog) {
                queued_claim = claim;
                queued_recovery = std::move(exact_recovery);
                queued_catalog = std::move(exact_catalog);
            },
            [&](RuntimeFirewallOperationCompletion terminal) noexcept {
                retained_terminal = std::move(terminal);
            });

    CHECK(disposition ==
          RuntimeFirewallImmediateDisposition::handed_off);
    REQUIRE(queued_claim);
    CHECK(queued_claim.phase ==
          RuntimeFirewallOperationPhase::worker_queued);
    CHECK(queued_claim.attempt == 0U);
    CHECK(queued_claim.runtime_generation == 77U);
    CHECK(queued_recovery.requested);
    CHECK(queued_recovery.missing_observed);
    REQUIRE(queued_recovery.cleanup_snapshot.has_value());
    CHECK(queued_recovery.cleanup_snapshot->runtime_generation == 77U);
    CHECK(queued_catalog == catalog);
    CHECK(coordinator.operation_is_current(queued_claim));
    CHECK_FALSE(retained_terminal.owned);

    retained_terminal = coordinator.terminate_operation_for_resnapshot(
        queued_claim,
        /*force_rerun=*/true);
    CHECK(retained_terminal.owned);
    CHECK_FALSE(coordinator.retry_pending());
}

TEST_CASE("runtime firewall operation owner accepts one exact preowned lease") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission);
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();
    const auto domain = std::make_shared<TestDomainState>();

    auto result = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        domain,
        admission,
        std::move(lease));

    CHECK(result.disposition ==
          RuntimeFirewallImmediateDisposition::handed_off);
    CHECK_FALSE(result.unaccepted_lease);
    const auto context = harness.owner->active_context();
    REQUIRE(context);
    REQUIRE(context->retained_mutation_lease);
    CHECK(context->retained_mutation_lease.get() == exact_lease);
    CHECK(context->retained_mutation_lease->token() == token);
    CHECK(admission.owns(*context->retained_mutation_lease));
    CHECK(harness.dispatch_calls == 1);

    harness.owner.reset();
    CHECK(harness.drain_calls == 0);
    CHECK_FALSE(context->retained_mutation_lease);
    CHECK_FALSE(context->worker_operation);
    CHECK_FALSE(context->terminal_owner);
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall operation owner returns rejected preowned lease unchanged") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    RuntimeMutationAdmission foreign_admission;
    auto lease = acquire_test_lease(admission);
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();

    auto foreign = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        std::make_shared<TestDomainState>(),
        foreign_admission,
        std::move(lease));

    CHECK(foreign.disposition ==
          RuntimeFirewallImmediateDisposition::rejected);
    REQUIRE(foreign.unaccepted_lease);
    CHECK(foreign.unaccepted_lease.get() == exact_lease);
    CHECK(foreign.unaccepted_lease->token() == token);
    CHECK(admission.owns(*foreign.unaccepted_lease));

    harness.owner->request_shutdown();
    auto shutdown = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(foreign.unaccepted_lease));

    CHECK(shutdown.disposition ==
          RuntimeFirewallImmediateDisposition::rejected);
    REQUIRE(shutdown.unaccepted_lease);
    CHECK(shutdown.unaccepted_lease.get() == exact_lease);
    CHECK(shutdown.unaccepted_lease->token() == token);
    shutdown.unaccepted_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall config preapply returns the exact lease after retiring its owner") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-preapply-terminal");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();
    std::size_t continuation_calls{0U};
    bool owner_retired_before_continuation{false};
    std::optional<RuntimeFirewallLifecycleTerminal> returned_terminal;
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal terminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                ++continuation_calls;
                owner_retired_before_continuation =
                    !harness.owner->active_context() &&
                    !harness.owner->pending_successor();
                returned_terminal.emplace(std::move(terminal));
                returned_lease = std::move(exact);
            }};

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    CHECK_FALSE(start.unaccepted_lease);
    CHECK_FALSE(start.unaccepted_continuation);
    const auto context = harness.owner->active_context();
    REQUIRE(context);
    REQUIRE(context->retained_mutation_lease);
    CHECK(context->retained_mutation_lease.get() == exact_lease);
    CHECK(context->retained_mutation_lease->token() == token);
    CHECK(context->preowned_terminal_continuation);

    // A firmware rebuild arriving after verification is background work.
    // It must not restart pre-apply while save-config holds the only writer.
    context->worker_succeeded = true;
    context->successor_mode = RuntimeFirewallOperationContext::SuccessorMode::none;
    harness.owner->defer(0U, 77U, {}, true, OwnedSnatRecovery{true, true});
    CHECK(context->force_successor);
    CHECK(context->trailing_snat_recovery.missing_observed);
    CHECK(context->successor_mode ==
          RuntimeFirewallOperationContext::SuccessorMode::none);
    CHECK_FALSE(context->retry_preapply(false));
    CHECK(context->preapply_requires_full_refresh());

    auto finalization_permit = harness.owner->
        prepare_preowned_continuation_finalization(context);
    REQUIRE(finalization_permit.has_value());

    // A caller cannot retire the lease before the coordinator's exact
    // terminal has won.
    CHECK_FALSE(harness.owner->complete_preowned_continuation(
        std::move(*finalization_permit),
        RuntimeFirewallOperationOwner::TerminalFinalizationProof{},
        RuntimeFirewallLifecycleTerminal{}));
    CHECK(harness.owner->active_context() == context);
    CHECK(continuation_calls == 0U);

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    // Direct coordinator termination is still not a TerminalOwner-finalized
    // control result and therefore cannot release the continuation.
    CHECK_FALSE(harness.owner->complete_preowned_continuation(
        std::move(*finalization_permit),
        RuntimeFirewallOperationOwner::TerminalFinalizationProof{},
        RuntimeFirewallLifecycleTerminal{}));
    CHECK(harness.owner->active_context() == context);
    CHECK(continuation_calls == 0U);

    harness.reject_control_post = true;
    context->terminal_owner->coordinator_terminal_sink()(
        std::move(completion));
    harness.reject_control_post = false;
    auto drain = context->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    CHECK(drain->kind() ==
          RuntimeFirewallDelayedTerminalOwner::DrainKind::coordinator);
    auto finalization_proof =
        drain->finish_coordinator_terminal();
    REQUIRE(finalization_proof.has_value());
    REQUIRE(static_cast<bool>(*finalization_proof));
    // A rejected owner/context match cannot mint a finalization permit or
    // consume the only proof retained for the exact context.
    CHECK_FALSE(harness.owner->
                    prepare_preowned_continuation_finalization({})
                    .has_value());
    CHECK(static_cast<bool>(*finalization_proof));
    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome =
        RuntimeFirewallLifecycleOutcome::verified_success;
    terminal.committed = true;
    terminal.commit_ambiguous = false;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*finalization_permit),
        std::move(*finalization_proof),
        std::move(terminal)));

    CHECK(continuation_calls == 1U);
    CHECK(owner_retired_before_continuation);
    CHECK_FALSE(harness.owner->active_context());
    REQUIRE(returned_terminal.has_value());
    CHECK(returned_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::verified_success);
    CHECK(returned_terminal->committed);
    CHECK_FALSE(returned_terminal->commit_ambiguous);
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(returned_lease->token() == token);
    CHECK(admission.owns(*returned_lease));

    CHECK_FALSE(harness.owner->
                    prepare_preowned_continuation_finalization(context)
                    .has_value());
    CHECK(continuation_calls == 1U);
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall config candidate accepts and returns its exact lease") {
    check_config_generation_accepts_and_returns_exact_lease(
        RuntimeFirewallLifecycleKind::config_candidate);
}

TEST_CASE(
    "runtime firewall config candidate replaces a background retry before handoff") {
    OwnerHarness harness;
    harness.create_owner();

    std::function<void()> retry_callback;
    std::size_t retry_runs{0U};
    const auto retry = harness.coordinator.schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        /*bounded_retry_count=*/3U,
        {},
        [&](const RuntimeFirewallRetryPlan&, auto callback) {
            retry_callback = std::move(callback);
            return 918;
        },
        [](std::uint64_t) { return true; },
        [&](std::size_t, OwnedSnatRecovery) { ++retry_runs; });
    REQUIRE(retry.schedule);
    REQUIRE(harness.coordinator.retry_pending());

    harness.owner->cancel_retry();
    CHECK_FALSE(harness.coordinator.retry_pending());
    REQUIRE(retry_callback);
    retry_callback();
    CHECK(retry_runs == 0U);

    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-candidate-after-background-retry");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto exact_token = lease->token();
    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [](RuntimeFirewallLifecycleTerminal,
               RuntimeFirewallOperationOwner::MutationLeasePtr) noexcept {}};

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_candidate,
        std::move(continuation));

    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    CHECK_FALSE(start.unaccepted_lease);
    const auto context = harness.owner->active_context();
    REQUIRE(context);
    REQUIRE(context->retained_mutation_lease);
    CHECK(context->retained_mutation_lease.get() == exact_lease);
    CHECK(context->retained_mutation_lease->token() == exact_token);
    CHECK(admission.owns(*context->retained_mutation_lease));

    harness.owner.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE(
    "preowned handoff preserves a promoted background successor until the next probe") {
    OwnerHarness harness;
    harness.create_owner();

    REQUIRE(harness.owner->start_immediate(
                /*attempt=*/0U,
                /*runtime_generation=*/77U,
                {},
                {},
                /*schedule_catalog_refresh=*/false,
                std::make_shared<TestDomainState>()) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto background = harness.owner->active_context();
    REQUIRE(background);

    harness.reject_control_post = true;
    harness.owner->terminate_before_worker(
        background,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt,
        /*force_rerun=*/true);
    harness.reject_control_post = false;
    REQUIRE(background->terminal_ready.load(std::memory_order_acquire));
    CHECK(harness.drain_calls == 0);

    // Model the production drain retaining its exact background intent as a
    // successor. The first probe drains the terminal but must not cancel the
    // newly promoted timer in the same call.
    harness.promote_successor_during_drain = true;
    harness.promotion_successor_mode =
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt;
    harness.owner->retire_ready_background_for_preowned_handoff();

    CHECK(harness.drain_calls == 1);
    CHECK(harness.promotion_retained);
    REQUIRE(harness.owner->active_context());
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK(harness.coordinator.retry_pending());

    // The next API probe snapshots the promoted context first and can then
    // retire its still-unstarted timer without a terminal-publication gap.
    harness.owner->retire_ready_background_for_preowned_handoff();
    CHECK_FALSE(harness.owner->active_context());
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(harness.coordinator.retry_pending());
}

TEST_CASE(
    "preowned handoff waits through a background terminal publication race") {
    OwnerHarness harness;
    harness.create_owner();

    REQUIRE(harness.owner->start_immediate(
                /*attempt=*/0U,
                /*runtime_generation=*/77U,
                {},
                {},
                /*schedule_catalog_refresh=*/false,
                std::make_shared<TestDomainState>()) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto background = harness.owner->active_context();
    REQUIRE(background);

    // First probe: the background envelope is still authoritative.
    harness.owner->retire_ready_background_for_preowned_handoff();
    CHECK(harness.drain_calls == 0);
    CHECK(harness.owner->active_context() == background);

    // Terminal publication wins after that probe. A rejected control post
    // models the ordinary drain being queued behind the config call.
    harness.promote_successor_during_drain = true;
    harness.promotion_successor_mode =
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt;
    harness.launch_promoted_successor = false;
    harness.reject_control_post = true;
    harness.owner->terminate_before_worker(
        background,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt,
        /*force_rerun=*/true);
    harness.reject_control_post = false;
    REQUIRE(background->terminal_ready.load(std::memory_order_acquire));
    CHECK(harness.drain_calls == 0);

    harness.owner->retire_ready_background_for_preowned_handoff();
    CHECK(harness.drain_calls == 1);
    CHECK_FALSE(harness.owner->active_context());
    REQUIRE(harness.owner->pending_successor());

    OwnedSnatRecovery recovery;
    PreparedNativeVpnCatalogPtr catalog;
    bool schedule_catalog_refresh{false};
    REQUIRE(harness.owner->
        absorb_pending_background_for_preowned_handoff(
            /*runtime_generation=*/77U,
            recovery,
            catalog,
            schedule_catalog_refresh));
    CHECK_FALSE(harness.owner->pending_successor());
}

TEST_CASE(
    "preowned handoff absorbs a detached background successor before exact config dispatch") {
    OwnerHarness harness;
    harness.create_owner();

    REQUIRE(harness.owner->start_immediate(
                /*attempt=*/0U,
                /*runtime_generation=*/77U,
                {},
                {},
                /*schedule_catalog_refresh=*/false,
                std::make_shared<TestDomainState>()) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto background = harness.owner->active_context();
    REQUIRE(background);

    // Config admission is independent of the already-running background
    // firewall pass. Keep this exact physical lease across the wait: neither
    // the background terminal nor its replaceable successor may consume it.
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-preapply-after-running-background");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto exact_token = lease->token();

    harness.promotion_snat_recovery.requested = true;
    harness.promotion_snat_recovery.missing_observed = true;
    harness.promotion_snat_recovery.cleanup_snapshot =
        OwnedConntrackCleanupSnapshot{
            77U, 0x00ffU, {0x0101U}, {0x0101U}, false};
    auto background_catalog =
        std::make_shared<PreparedNativeVpnCatalog>();
    background_catalog->runtime_generation = 77U;
    background_catalog->schedule_catalog_refresh = false;
    harness.promotion_prepared_catalog = background_catalog;
    harness.promotion_schedule_catalog_refresh = true;
    harness.promote_successor_during_drain = true;
    harness.promotion_successor_mode =
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt;
    harness.launch_promoted_successor = false;

    harness.reject_control_post = true;
    harness.owner->terminate_before_worker(
        background,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt,
        /*force_rerun=*/true);
    harness.reject_control_post = false;
    REQUIRE(background->terminal_ready.load(std::memory_order_acquire));
    harness.owner->retire_ready_background_for_preowned_handoff();

    const auto* pending = harness.owner->pending_successor_state();
    REQUIRE(pending != nullptr);
    CHECK(pending->lifecycle_kind ==
          RuntimeFirewallLifecycleKind::background);
    CHECK_FALSE(pending->retained_mutation_lease);
    CHECK_FALSE(pending->lifecycle_completion);
    CHECK_FALSE(pending->preowned_terminal_continuation);

    OwnedSnatRecovery foreground_recovery;
    PreparedNativeVpnCatalogPtr foreground_catalog;
    bool foreground_schedule_catalog_refresh{false};
    REQUIRE(harness.owner->
        absorb_pending_background_for_preowned_handoff(
            /*runtime_generation=*/77U,
            foreground_recovery,
            foreground_catalog,
            foreground_schedule_catalog_refresh));
    CHECK_FALSE(harness.owner->active_context());
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(harness.coordinator.retry_pending());
    CHECK(foreground_recovery.requested);
    CHECK(foreground_recovery.missing_observed);
    REQUIRE(foreground_recovery.cleanup_snapshot.has_value());
    CHECK(foreground_recovery.cleanup_snapshot
              ->runtime_generation == 77U);
    REQUIRE(foreground_catalog);
    CHECK(foreground_catalog != background_catalog);
    CHECK(foreground_catalog->runtime_generation == 77U);
    CHECK(foreground_catalog->schedule_catalog_refresh);
    CHECK_FALSE(background_catalog->schedule_catalog_refresh);
    CHECK(foreground_schedule_catalog_refresh);
    CHECK(harness.timer_with_label(
              "runtime-firewall-terminal-watchdog").cancelled);
    REQUIRE(admission.active().has_value());
    CHECK(admission.active()->token == exact_token);

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [](RuntimeFirewallLifecycleTerminal,
               RuntimeFirewallOperationOwner::MutationLeasePtr) noexcept {}};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(foreground_recovery),
        foreground_catalog,
        foreground_schedule_catalog_refresh,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));

    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    CHECK_FALSE(start.unaccepted_lease);
    const auto foreground = harness.owner->active_context();
    REQUIRE(foreground);
    REQUIRE(foreground->retained_mutation_lease);
    CHECK(foreground->retained_mutation_lease.get() == exact_lease);
    CHECK(foreground->retained_mutation_lease->token() == exact_token);
    CHECK(admission.owns(*foreground->retained_mutation_lease));
    CHECK(harness.dispatch_calls == 2);
    CHECK(harness.dispatched_recovery.requested);
    CHECK(harness.dispatched_recovery.missing_observed);
    REQUIRE(harness.dispatched_recovery.cleanup_snapshot.has_value());
    CHECK(harness.dispatched_recovery.cleanup_snapshot
              ->runtime_generation == 77U);
    CHECK(harness.dispatched_catalog == foreground_catalog);
    REQUIRE(harness.dispatched_catalog);
    CHECK(harness.dispatched_catalog->schedule_catalog_refresh);
    CHECK(harness.dispatched_schedule_catalog_refresh);

    harness.owner.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE(
    "preowned handoff restores absorbed background intent after a clean start rejection") {
    OwnerHarness harness;
    harness.create_owner();

    REQUIRE(harness.owner->start_immediate(
                /*attempt=*/0U,
                /*runtime_generation=*/77U,
                {},
                {},
                /*schedule_catalog_refresh=*/false,
                std::make_shared<TestDomainState>()) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto background = harness.owner->active_context();
    REQUIRE(background);

    harness.promotion_snat_recovery.requested = true;
    harness.promotion_snat_recovery.missing_observed = true;
    harness.promotion_snat_recovery.cleanup_snapshot =
        OwnedConntrackCleanupSnapshot{
            77U, 0x00ffU, {0x0a0aU}, {0x0a0aU}, false};
    auto exact_catalog = std::make_shared<PreparedNativeVpnCatalog>();
    exact_catalog->runtime_generation = 77U;
    exact_catalog->schedule_catalog_refresh = true;
    harness.promotion_prepared_catalog = exact_catalog;
    harness.promotion_schedule_catalog_refresh = true;
    harness.promote_successor_during_drain = true;
    harness.promotion_successor_mode =
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt;
    harness.launch_promoted_successor = false;
    harness.reject_control_post = true;
    harness.owner->terminate_before_worker(
        background,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt,
        /*force_rerun=*/true);
    harness.reject_control_post = false;
    harness.owner->retire_ready_background_for_preowned_handoff();
    REQUIRE(harness.owner->pending_successor());

    OwnedSnatRecovery recovery;
    PreparedNativeVpnCatalogPtr catalog;
    bool schedule_catalog_refresh{false};
    REQUIRE(harness.owner->
        absorb_pending_background_for_preowned_handoff(
            /*runtime_generation=*/77U,
            recovery,
            catalog,
            schedule_catalog_refresh));
    REQUIRE(catalog == exact_catalog);
    REQUIRE(schedule_catalog_refresh);

    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-preapply-clean-rejection");
    REQUIRE(lease);
    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [](RuntimeFirewallLifecycleTerminal,
               RuntimeFirewallOperationOwner::MutationLeasePtr) noexcept {}};
    auto rejected = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        recovery,
        catalog,
        schedule_catalog_refresh,
        {},
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));
    REQUIRE(rejected.disposition ==
            RuntimeFirewallImmediateDisposition::rejected);
    REQUIRE(rejected.unaccepted_lease);

    // This is the daemon rollback path: the exact foreground copies remain
    // available and are durably deferred again before the lease is returned.
    harness.owner->defer(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        catalog,
        schedule_catalog_refresh,
        recovery);
    REQUIRE(harness.owner->active_context());
    CHECK(harness.coordinator.retry_pending());
    auto callback = harness.timer_with_label(
        "runtime-firewall-admission-retry").callback;
    callback();
    CHECK(harness.dispatch_calls == 2);
    CHECK(harness.dispatched_recovery.requested);
    CHECK(harness.dispatched_recovery.missing_observed);
    REQUIRE(harness.dispatched_recovery.cleanup_snapshot.has_value());
    CHECK(harness.dispatched_recovery.cleanup_snapshot
              ->runtime_generation == 77U);
    CHECK(harness.dispatched_catalog == exact_catalog);
    CHECK(harness.dispatched_schedule_catalog_refresh);

    rejected.unaccepted_lease.reset();
    harness.owner.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE(
    "preowned handoff filters stale detached background payload") {
    OwnerHarness harness;
    harness.create_owner();

    REQUIRE(harness.owner->start_immediate(
                /*attempt=*/0U,
                /*runtime_generation=*/77U,
                {},
                {},
                /*schedule_catalog_refresh=*/false,
                std::make_shared<TestDomainState>()) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto background = harness.owner->active_context();
    REQUIRE(background);

    harness.promotion_runtime_generation = 76U;
    harness.promotion_snat_recovery.requested = true;
    harness.promotion_snat_recovery.missing_observed = true;
    harness.promotion_snat_recovery.cleanup_snapshot =
        OwnedConntrackCleanupSnapshot{
            76U, 0x00ffU, {0x0303U}, {0x0303U}, false};
    auto stale_catalog =
        std::make_shared<PreparedNativeVpnCatalog>();
    stale_catalog->runtime_generation = 76U;
    harness.promotion_prepared_catalog = stale_catalog;
    harness.promotion_schedule_catalog_refresh = true;
    harness.promote_successor_during_drain = true;
    harness.promotion_successor_mode =
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt;
    harness.launch_promoted_successor = false;
    harness.reject_control_post = true;
    harness.owner->terminate_before_worker(
        background,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt,
        /*force_rerun=*/true);
    harness.reject_control_post = false;
    REQUIRE(background->terminal_ready.load(std::memory_order_acquire));
    harness.owner->retire_ready_background_for_preowned_handoff();
    REQUIRE(harness.owner->pending_successor());

    OwnedSnatRecovery foreground_recovery;
    PreparedNativeVpnCatalogPtr foreground_catalog;
    bool foreground_schedule_catalog_refresh{false};
    REQUIRE(harness.owner->
        absorb_pending_background_for_preowned_handoff(
            /*runtime_generation=*/77U,
            foreground_recovery,
            foreground_catalog,
            foreground_schedule_catalog_refresh));
    CHECK(foreground_recovery.requested);
    CHECK(foreground_recovery.missing_observed);
    CHECK_FALSE(foreground_recovery.cleanup_snapshot.has_value());
    CHECK_FALSE(foreground_catalog);
    CHECK(foreground_schedule_catalog_refresh);
    CHECK_FALSE(harness.owner->pending_successor());
}

TEST_CASE(
    "preowned handoff preserves catalog refresh without a prepared catalog") {
    OwnerHarness harness;
    harness.create_owner();

    REQUIRE(harness.owner->start_immediate(
                /*attempt=*/0U,
                /*runtime_generation=*/77U,
                {},
                {},
                /*schedule_catalog_refresh=*/false,
                std::make_shared<TestDomainState>()) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto background = harness.owner->active_context();
    REQUIRE(background);

    harness.promote_successor_during_drain = true;
    harness.promotion_successor_mode =
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt;
    harness.promotion_schedule_catalog_refresh = true;
    harness.launch_promoted_successor = false;
    harness.reject_control_post = true;
    harness.owner->terminate_before_worker(
        background,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt,
        /*force_rerun=*/true);
    harness.reject_control_post = false;
    REQUIRE(background->terminal_ready.load(std::memory_order_acquire));
    harness.owner->retire_ready_background_for_preowned_handoff();
    REQUIRE(harness.owner->pending_successor());

    OwnedSnatRecovery foreground_recovery;
    PreparedNativeVpnCatalogPtr foreground_catalog;
    bool foreground_schedule_catalog_refresh{false};
    REQUIRE(harness.owner->
        absorb_pending_background_for_preowned_handoff(
            /*runtime_generation=*/77U,
            foreground_recovery,
            foreground_catalog,
            foreground_schedule_catalog_refresh));
    CHECK_FALSE(foreground_catalog);
    CHECK(foreground_schedule_catalog_refresh);
    CHECK_FALSE(harness.owner->pending_successor());
}

TEST_CASE("runtime firewall config rollback accepts and returns its exact lease") {
    check_config_generation_accepts_and_returns_exact_lease(
        RuntimeFirewallLifecycleKind::config_rollback);
}

TEST_CASE("runtime firewall config candidate retry keeps exact authority") {
    check_config_generation_retry_keeps_exact_authority(
        RuntimeFirewallLifecycleKind::config_candidate);
}

TEST_CASE("runtime firewall config rollback retry keeps exact authority") {
    check_config_generation_retry_keeps_exact_authority(
        RuntimeFirewallLifecycleKind::config_rollback);
}

TEST_CASE("runtime firewall START and RESTART reject config continuations") {
    for (const auto lifecycle_kind : {
             RuntimeFirewallLifecycleKind::start_from_stopped,
             RuntimeFirewallLifecycleKind::restart_active}) {
        OwnerHarness harness;
        harness.create_owner();
        RuntimeMutationAdmission admission;
        auto lease = acquire_test_lease(
            admission, "lifecycle-rejects-config-continuation");
        REQUIRE(lease);
        auto* const exact_lease = lease.get();
        const auto token = lease->token();
        std::size_t continuation_calls{0U};
        RuntimeFirewallOperationOwner::PreownedTerminalContinuation
            continuation{
                [&](RuntimeFirewallLifecycleTerminal,
                    RuntimeFirewallOperationOwner::MutationLeasePtr)
                    noexcept { ++continuation_calls; }};

        auto rejected = harness.owner->start_immediate_preowned(
            /*attempt=*/0U,
            /*runtime_generation=*/77U,
            {},
            {},
            /*schedule_catalog_refresh=*/false,
            std::make_shared<TestDomainState>(),
            admission,
            std::move(lease),
            {},
            lifecycle_kind,
            std::move(continuation));

        CHECK(rejected.disposition ==
              RuntimeFirewallImmediateDisposition::rejected);
        REQUIRE(rejected.unaccepted_lease);
        CHECK(rejected.unaccepted_lease.get() == exact_lease);
        CHECK(rejected.unaccepted_lease->token() == token);
        CHECK(admission.owns(*rejected.unaccepted_lease));
        CHECK(rejected.unaccepted_continuation);
        CHECK(continuation_calls == 0U);
        CHECK_FALSE(harness.owner->active_context());
        rejected.unaccepted_continuation = {};
        rejected.unaccepted_lease.reset();
        CHECK_FALSE(admission.active().has_value());
    }
}

TEST_CASE("runtime firewall config preapply cancels a retry before returning its lease") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-preapply-trailing-retry");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    std::optional<RuntimeFirewallLifecycleTerminal> returned_terminal;
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal terminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                returned_terminal.emplace(std::move(terminal));
                returned_lease = std::move(exact);
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    harness.reject_control_post = true;
    context->terminal_owner->coordinator_terminal_sink()(
        std::move(completion));
    harness.reject_control_post = false;
    auto drain = context->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    auto permit = harness.owner->
        prepare_preowned_continuation_finalization(context);
    REQUIRE(permit.has_value());
    auto proof = drain->finish_coordinator_terminal();
    REQUIRE(proof.has_value());

    std::function<void()> retry_callback;
    std::size_t retry_runs{0U};
    const auto retry = harness.coordinator.schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        /*bounded_retry_count=*/3U,
        {},
        [&](const RuntimeFirewallRetryPlan&, auto callback) {
            retry_callback = std::move(callback);
            return 919;
        },
        [](std::uint64_t) { return true; },
        [&](std::size_t, OwnedSnatRecovery) { ++retry_runs; });
    REQUIRE(retry.schedule);
    REQUIRE(harness.coordinator.retry_pending());

    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome =
        RuntimeFirewallLifecycleOutcome::verified_success;
    terminal.committed = true;
    terminal.commit_ambiguous = false;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*permit),
        std::move(*proof),
        std::move(terminal)));

    CHECK_FALSE(harness.owner->active_context());
    REQUIRE(returned_terminal.has_value());
    CHECK(returned_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::verified_success);
    CHECK(returned_terminal->committed);
    CHECK_FALSE(returned_terminal->commit_ambiguous);
    CHECK_FALSE(returned_terminal->transient);
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(admission.owns(*returned_lease));
    CHECK_FALSE(harness.coordinator.retry_pending());
    REQUIRE(retry_callback);
    retry_callback();
    CHECK(retry_runs == 0U);
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("cold boot finalization keeps its proof and lease behind a queued coordinator claim") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "cold-boot-finalization-proof");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto exact_token = lease->token();
    std::size_t continuation_calls{0U};
    std::optional<RuntimeFirewallLifecycleTerminal> returned_terminal;
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal terminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                ++continuation_calls;
                returned_terminal.emplace(std::move(terminal));
                returned_lease = std::move(exact);
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::cold_boot,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    harness.reject_control_post = true;
    context->terminal_owner->coordinator_terminal_sink()(
        std::move(completion));
    harness.reject_control_post = false;

    std::function<void()> foreign_retry_callback;
    RuntimeFirewallOperationClaim foreign_claim;
    const auto foreign = harness.coordinator
        .schedule_operation_with_terminal(
            /*attempt=*/0U,
            /*runtime_generation=*/77U,
            /*bounded_retry_count=*/3U,
            {},
            [&](const RuntimeFirewallRetryPlan&, auto callback) {
                foreign_retry_callback = std::move(callback);
                return 920;
            },
            [](std::uint64_t) { return true; },
            [&](RuntimeFirewallOperationClaim claim,
                OwnedSnatRecovery) noexcept {
                foreign_claim = claim;
            },
            [](RuntimeFirewallOperationCompletion) noexcept {});
    REQUIRE(foreign.schedule);
    REQUIRE(foreign_retry_callback);
    foreign_retry_callback();
    REQUIRE(foreign_claim);
    REQUIRE(harness.coordinator.retry_pending());

    // Keep the synthetic harness from immediately draining the re-armed
    // terminal through its simplified callback. Production re-enters the
    // same typed drain only after the shared coordinator claim releases.
    harness.reject_control_post = true;
    {
        auto blocked_drain =
            context->terminal_owner->try_begin_drain();
        REQUIRE(blocked_drain.has_value());
        CHECK_FALSE(harness.owner->
            prepare_preowned_continuation_finalization(context)
                .has_value());
    }
    harness.reject_control_post = false;
    CHECK(harness.owner->active_context() == context);
    CHECK(continuation_calls == 0U);
    REQUIRE(context->retained_mutation_lease);
    CHECK(context->retained_mutation_lease.get() == exact_lease);
    CHECK(context->retained_mutation_lease->token() == exact_token);
    CHECK(admission.owns(*context->retained_mutation_lease));

    const auto foreign_terminal =
        harness.coordinator.terminate_operation_for_resnapshot(
            foreign_claim,
            /*force_rerun=*/false);
    REQUIRE(foreign_terminal.owned);
    CHECK_FALSE(harness.coordinator.retry_pending());

    auto drain = context->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    auto permit = harness.owner->
        prepare_preowned_continuation_finalization(context);
    REQUIRE(permit.has_value());
    auto proof = drain->finish_coordinator_terminal();
    REQUIRE(proof.has_value());
    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome =
        RuntimeFirewallLifecycleOutcome::verified_success;
    terminal.committed = true;
    terminal.commit_ambiguous = false;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*permit),
        std::move(*proof),
        std::move(terminal)));

    CHECK_FALSE(harness.owner->active_context());
    REQUIRE(returned_terminal.has_value());
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(returned_lease->token() == exact_token);
    CHECK(admission.owns(*returned_lease));
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall config preapply rejection returns its exact continuation") {
    OwnerHarness harness;
    harness.create_owner();
    harness.owner->request_shutdown();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-preapply-rejected");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();
    std::size_t continuation_calls{0U};
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                ++continuation_calls;
                returned_lease = std::move(exact);
            }};
    auto rejected = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));

    CHECK(rejected.disposition ==
          RuntimeFirewallImmediateDisposition::rejected);
    REQUIRE(rejected.unaccepted_lease);
    CHECK(rejected.unaccepted_lease.get() == exact_lease);
    CHECK(rejected.unaccepted_lease->token() == token);
    CHECK(admission.owns(*rejected.unaccepted_lease));
    REQUIRE(rejected.unaccepted_continuation);
    CHECK(continuation_calls == 0U);

    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome = RuntimeFirewallLifecycleOutcome::shutdown;
    terminal.commit_ambiguous = false;
    rejected.unaccepted_continuation.invoke(
        std::move(terminal),
        std::move(rejected.unaccepted_lease));
    CHECK(continuation_calls == 1U);
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(returned_lease->token() == token);
    rejected.unaccepted_continuation.invoke(
        RuntimeFirewallLifecycleTerminal{}, {});
    CHECK(continuation_calls == 1U);
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall config preapply only retries unfinished work within the foreground budget") {
    RuntimeFirewallOperationContext context;
    context.lifecycle_kind = RuntimeFirewallLifecycleKind::config_preapply;
    context.completion.rerun_requested = true;
    CHECK(context.preapply_requires_full_refresh());
    CHECK_FALSE(context.retry_preapply(false));

    context.successor_mode =
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt;
    CHECK(context.retry_preapply(false));
    CHECK_FALSE(context.retry_preapply(true));
    context.worker_commit_ambiguous = true;
    CHECK_FALSE(context.retry_preapply(false));
    context.worker_commit_ambiguous = false;
    context.worker_succeeded = true;
    CHECK_FALSE(context.retry_preapply(false));
    context.worker_succeeded = false;
    context.completion.rerun_requested = false;
    context.queued_claim.attempt = kRuntimeFirewallStartBoundedRetryCount;
    CHECK_FALSE(context.retry_preapply(false));
    CHECK(context.preapply_requires_full_refresh());
}

TEST_CASE("runtime firewall config preapply retry keeps the writer but consumes a fresh worker result") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-preapply-successor");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();
    const auto first_domain = std::make_shared<TestDomainState>();
    first_domain->core_publication.prepared = true;
    std::size_t continuation_calls{0U};
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                ++continuation_calls;
                returned_lease = std::move(exact);
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        first_domain,
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    CHECK(completed->domain_state == first_domain);
    completed->preapply_commit_observed = true;

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::
            reschedule_retry,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/false));
    CHECK_FALSE(completed->retained_mutation_lease);
    CHECK_FALSE(completed->preowned_terminal_continuation);
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);

    const auto* pending = harness.owner->pending_successor_state();
    REQUIRE(pending != nullptr);
    CHECK_FALSE(pending->domain_state);
    REQUIRE(pending->retained_mutation_lease);
    CHECK(pending->retained_mutation_lease.get() == exact_lease);
    CHECK(pending->retained_mutation_lease->token() == token);
    CHECK(pending->preowned_terminal_continuation);
    CHECK(pending->preapply_commit_observed);
    auto pending_watchdog = harness.timer_with_label(
        "runtime-firewall-terminal-watchdog").callback;

    // A simultaneous firmware event must not reset the retry counter,
    // even if scheduling fails and the watchdog has to take over.
    harness.throw_oneshot_schedule = true;
    CHECK_THROWS_WITH(
        harness.owner->defer(0U, 77U, {}, true, OwnedSnatRecovery{true, true}),
        "oneshot schedule failed");
    CHECK_FALSE(harness.owner->active_context());
    pending = harness.owner->pending_successor_state();
    REQUIRE(pending != nullptr);
    CHECK(pending->domain_state != first_domain);
    REQUIRE(pending->retained_mutation_lease);
    CHECK(pending->retained_mutation_lease.get() == exact_lease);
    CHECK(pending->retained_mutation_lease->token() == token);
    CHECK(pending->preowned_terminal_continuation);
    CHECK(continuation_calls == 0U);

    CHECK(pending->mode ==
          RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry);
    CHECK(pending->snat_recovery.missing_observed);
    harness.throw_oneshot_schedule = false;
    REQUIRE(pending_watchdog);
    pending_watchdog();
    CHECK_FALSE(harness.owner->pending_successor());
    const auto successor = harness.owner->active_context();
    REQUIRE(successor);
    CHECK(successor->domain_state != first_domain);
    const auto successor_domain =
        std::dynamic_pointer_cast<TestDomainState>(
            successor->domain_state);
    REQUIRE(successor_domain);
    CHECK_FALSE(successor_domain->core_publication.prepared);
    REQUIRE(successor->retained_mutation_lease);
    CHECK(successor->retained_mutation_lease.get() == exact_lease);
    CHECK(successor->retained_mutation_lease->token() == token);
    CHECK(successor->preowned_terminal_continuation);
    CHECK(successor->preapply_commit_observed);
    CHECK(continuation_calls == 0U);

    auto& worker_retry = harness.timer_with_label(
        "runtime-firewall-retry");
    REQUIRE(worker_retry.callback);
    worker_retry.callback();
    CHECK(harness.dispatch_calls == 2);
    CHECK(harness.dispatched_claim.attempt == 1U);
    completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    harness.reject_control_post = true;
    successor->terminal_owner->coordinator_terminal_sink()(
        std::move(completion));
    harness.reject_control_post = false;
    auto drain = successor->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    CHECK(drain->kind() ==
          RuntimeFirewallDelayedTerminalOwner::DrainKind::coordinator);
    auto finalization_permit = harness.owner->
        prepare_preowned_continuation_finalization(successor);
    REQUIRE(finalization_permit.has_value());
    auto finalization_proof =
        drain->finish_coordinator_terminal();
    REQUIRE(finalization_proof.has_value());
    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome =
        RuntimeFirewallLifecycleOutcome::verified_success;
    terminal.committed = true;
    terminal.commit_ambiguous = false;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*finalization_permit),
        std::move(*finalization_proof),
        std::move(terminal)));
    CHECK(continuation_calls == 1U);
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(returned_lease->token() == token);
    CHECK(admission.owns(*returned_lease));
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall config preapply no-plan terminal preserves prior commit") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-preapply-no-plan");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    std::optional<RuntimeFirewallLifecycleTerminal> returned_terminal;
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal terminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                returned_terminal.emplace(std::move(terminal));
                returned_lease = std::move(exact);
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    completed->preapply_commit_observed = true;

    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::
            reschedule_retry,
        /*attempt=*/3U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);

    REQUIRE(harness.owner->launch_pending_successor());
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(harness.owner->active_context());
    REQUIRE(returned_terminal.has_value());
    CHECK(returned_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::not_verified);
    CHECK(returned_terminal->committed);
    CHECK_FALSE(returned_terminal->commit_ambiguous);
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(admission.owns(*returned_lease));
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall config preapply shutdown publishes only outside its destructor") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "config-preapply-shutdown");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();
    std::size_t continuation_calls{0U};
    bool pending_retired_before_continuation{false};
    std::optional<RuntimeFirewallLifecycleTerminal> returned_terminal;
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal terminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                ++continuation_calls;
                pending_retired_before_continuation =
                    !harness.owner->active_context() &&
                    !harness.owner->pending_successor();
                returned_terminal.emplace(std::move(terminal));
                returned_lease = std::move(exact);
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    completed->preapply_commit_observed = true;
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);
    REQUIRE(harness.owner->pending_successor());
    CHECK(harness.owner->pending_successor_state()
              ->preapply_commit_observed);

    SUBCASE("normal shutdown returns the exact lease") {
        harness.owner->request_shutdown();
        harness.owner->cancel_pending_work();
        CHECK(continuation_calls == 1U);
        CHECK(pending_retired_before_continuation);
        CHECK_FALSE(harness.owner->pending_successor());
        REQUIRE(returned_terminal.has_value());
        CHECK(returned_terminal->outcome ==
              RuntimeFirewallLifecycleOutcome::shutdown);
        CHECK(returned_terminal->committed);
        CHECK_FALSE(returned_terminal->commit_ambiguous);
        REQUIRE(returned_lease);
        CHECK(returned_lease.get() == exact_lease);
        CHECK(returned_lease->token() == token);
        CHECK(admission.owns(*returned_lease));
        CHECK(harness.timer_with_label(
                  "runtime-firewall-terminal-watchdog").cancelled);
        returned_lease.reset();
        CHECK_FALSE(admission.active().has_value());
    }

    SUBCASE("destructor fallback never invokes external continuation") {
        harness.owner.reset();
        CHECK(continuation_calls == 0U);
        CHECK_FALSE(returned_terminal.has_value());
        CHECK_FALSE(returned_lease);
        CHECK_FALSE(admission.active().has_value());
        CHECK(harness.timer_with_label(
                  "runtime-firewall-terminal-watchdog").cancelled);
    }
}

TEST_CASE("runtime firewall operation owner returns exact preowned lease while another context is active") {
    OwnerHarness harness;
    harness.create_owner();
    REQUIRE(harness.owner->start_immediate(
                /*attempt=*/0U,
                /*runtime_generation=*/77U,
                {},
                {},
                /*schedule_catalog_refresh=*/true,
                std::make_shared<TestDomainState>()) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto active = harness.owner->active_context();
    REQUIRE(active);

    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "active-context-preowned");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();

    auto rejected = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease));

    CHECK(rejected.disposition ==
          RuntimeFirewallImmediateDisposition::rejected);
    REQUIRE(rejected.unaccepted_lease);
    CHECK(rejected.unaccepted_lease.get() == exact_lease);
    CHECK(rejected.unaccepted_lease->token() == token);
    CHECK(admission.owns(*rejected.unaccepted_lease));
    CHECK(harness.owner->active_context() == active);
    CHECK(harness.dispatch_calls == 1);

    rejected.unaccepted_lease.reset();
    CHECK_FALSE(admission.active().has_value());
    harness.owner->terminate_before_worker(
        active,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::none,
        /*force_rerun=*/false);
}

TEST_CASE("runtime firewall operation owner preserves one exact retained lease across scheduler failure") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "pending-successor-preowned");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    REQUIRE_FALSE(start.unaccepted_lease);
    auto completed = harness.owner->active_context();
    REQUIRE(completed);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/true));
    CHECK_FALSE(completed->retained_mutation_lease);
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);

    const auto* pending = harness.owner->pending_successor_state();
    REQUIRE(pending != nullptr);
    REQUIRE(pending->retained_mutation_lease);
    CHECK(pending->retained_mutation_lease.get() == exact_lease);
    CHECK(pending->retained_mutation_lease->token() == token);
    CHECK(admission.owns(*pending->retained_mutation_lease));
    auto pending_watchdog = harness.timer_with_label(
        "runtime-firewall-terminal-watchdog").callback;

    SUBCASE("schedule_oneshot throws") {
        harness.throw_oneshot_schedule = true;
    }
    SUBCASE("schedule_oneshot rejects registration") {
        harness.reject_oneshot_schedule = true;
    }

    bool first_launch = true;
    CHECK_NOTHROW(first_launch =
                      harness.owner->launch_pending_successor());
    CHECK_FALSE(first_launch);
    CHECK_FALSE(harness.owner->active_context());
    pending = harness.owner->pending_successor_state();
    REQUIRE(pending != nullptr);
    REQUIRE(pending->retained_mutation_lease);
    CHECK(pending->retained_mutation_lease.get() == exact_lease);
    CHECK(pending->retained_mutation_lease->token() == token);
    CHECK(admission.owns(*pending->retained_mutation_lease));

    harness.throw_oneshot_schedule = false;
    harness.reject_oneshot_schedule = false;
    CHECK_NOTHROW(pending_watchdog());
    CHECK_FALSE(harness.owner->pending_successor());
    auto launched = harness.owner->active_context();
    REQUIRE(launched);
    REQUIRE(launched->retained_mutation_lease);
    CHECK(launched->retained_mutation_lease.get() == exact_lease);
    CHECK(launched->retained_mutation_lease->token() == token);
    CHECK(admission.owns(*launched->retained_mutation_lease));
    CHECK(harness.coordinator.retry_pending());
    CHECK(harness.timer_with_label(
              "runtime-firewall-terminal-watchdog").cancelled);
    // A late callback from the promoted timer is serial-fenced and cannot
    // disturb the successor which now owns the exact authority.
    CHECK_NOTHROW(pending_watchdog());
    CHECK(harness.owner->active_context() == launched);

    launched.reset();
    completed.reset();
    harness.owner.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall operation owner preserves exact retry authority across scheduler failure") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "retry-successor-preowned");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::restart_active);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    auto completed = harness.owner->active_context();
    REQUIRE(completed);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/true));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);
    auto pending_watchdog = harness.timer_with_label(
        "runtime-firewall-terminal-watchdog").callback;

    SUBCASE("schedule_oneshot throws") {
        harness.throw_oneshot_schedule = true;
        CHECK_THROWS(harness.owner->launch_pending_successor());
    }
    SUBCASE("schedule_oneshot rejects registration") {
        harness.reject_oneshot_schedule = true;
        CHECK_FALSE(harness.owner->launch_pending_successor());
    }

    CHECK_FALSE(harness.owner->active_context());
    const auto* pending = harness.owner->pending_successor_state();
    REQUIRE(pending != nullptr);
    REQUIRE(pending->retained_mutation_lease);
    CHECK(pending->retained_mutation_lease.get() == exact_lease);
    CHECK(pending->retained_mutation_lease->token() == token);
    CHECK(pending->lifecycle_completion);
    CHECK(pending->lifecycle_kind ==
          RuntimeFirewallLifecycleKind::restart_active);
    CHECK_FALSE(lifecycle.wait.ready());

    harness.throw_oneshot_schedule = false;
    harness.reject_oneshot_schedule = false;
    CHECK_NOTHROW(pending_watchdog());
    auto launched = harness.owner->active_context();
    REQUIRE(launched);
    REQUIRE(launched->retained_mutation_lease);
    CHECK(launched->retained_mutation_lease.get() == exact_lease);
    CHECK(launched->retained_mutation_lease->token() == token);
    CHECK(launched->lifecycle_completion);
    CHECK(launched->lifecycle_kind ==
          RuntimeFirewallLifecycleKind::restart_active);
    CHECK_FALSE(lifecycle.wait.ready());
    CHECK(harness.timer_with_label(
              "runtime-firewall-terminal-watchdog").cancelled);

    launched.reset();
    completed.reset();
    harness.owner.reset();
    CHECK(harness.drain_calls == 0);
    CHECK_FALSE(admission.active().has_value());
    const auto terminal = lifecycle.wait.try_get();
    REQUIRE(terminal.has_value());
    CHECK(terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::not_verified);
}

TEST_CASE("runtime firewall START exhaustion releases admission before lifecycle terminal") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "start-exhausted-preowned");
    REQUIRE(lease);
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::start_from_stopped);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    auto completed = harness.owner->active_context();
    REQUIRE(completed);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/false);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*attempt=*/3U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);

    REQUIRE(harness.owner->launch_pending_successor());
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(harness.owner->active_context());
    CHECK_FALSE(admission.active().has_value());
    const auto terminal = lifecycle.wait.try_get();
    REQUIRE(terminal.has_value());
    CHECK(terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::not_verified);
    CHECK(harness.timer_with_label(
              "runtime-firewall-terminal-watchdog").cancelled);
}

TEST_CASE("runtime firewall foreground transport rejection budget is bounded") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "bounded-transport-preowned");
    REQUIRE(lease);
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::restart_active);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    CHECK(harness.owner->note_foreground_transport_rejection(context));
    CHECK(harness.owner->note_foreground_transport_rejection(context));
    CHECK(harness.owner->note_foreground_transport_rejection(context));
    CHECK_FALSE(
        harness.owner->note_foreground_transport_rejection(context));
    CHECK(context->foreground_transport_rejections == 4U);
    CHECK(context->foreground_transport_exhausted);

    harness.owner.reset();
    CHECK_FALSE(admission.active().has_value());
    REQUIRE(lifecycle.wait.try_get().has_value());
}

TEST_CASE("runtime firewall background cancel cannot cancel a foreground lifecycle timer") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "foreground-timer-preowned");
    REQUIRE(lease);
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::start_from_stopped);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    auto completed = harness.owner->active_context();
    REQUIRE(completed);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);
    REQUIRE(harness.owner->launch_pending_successor());
    const auto foreground_timer_context =
        harness.owner->active_context();
    REQUIRE(foreground_timer_context);
    REQUIRE(harness.coordinator.retry_pending());
    auto& timer = harness.timer_with_label(
        "runtime-firewall-admission-retry");
    CHECK_FALSE(timer.cancelled);

    harness.owner->cancel_retry();

    CHECK(harness.owner->active_context() ==
          foreground_timer_context);
    CHECK(harness.coordinator.retry_pending());
    CHECK_FALSE(timer.cancelled);
    CHECK_FALSE(lifecycle.wait.ready());
    CHECK(admission.active().has_value());

    harness.owner.reset();
    CHECK_FALSE(admission.active().has_value());
    REQUIRE(lifecycle.wait.try_get().has_value());
}

TEST_CASE("process cleanup converts a foreground timer into one exact preowned terminal") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "process-cleanup-foreground-timer");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto exact_token = lease->token();
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;
    std::optional<RuntimeFirewallLifecycleTerminal> returned_terminal;
    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal terminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                returned_terminal.emplace(std::move(terminal));
                returned_lease = std::move(exact);
            }};

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::config_preapply,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);
    REQUIRE(harness.owner->launch_pending_successor());
    const auto timer_context = harness.owner->active_context();
    REQUIRE(timer_context);
    REQUIRE(harness.coordinator.retry_pending());
    auto& timer = harness.timer_with_label(
        "runtime-firewall-admission-retry");

    harness.reject_control_post = true;
    harness.owner->prepare_for_process_cleanup();

    CHECK_FALSE(harness.coordinator.retry_pending());
    CHECK(timer.cancelled);
    CHECK(harness.owner->active_context() == timer_context);
    REQUIRE(timer_context->retained_mutation_lease);
    CHECK(timer_context->retained_mutation_lease.get() == exact_lease);
    CHECK(admission.owns(*timer_context->retained_mutation_lease));
    auto drain = timer_context->terminal_owner->try_begin_drain();
    REQUIRE(drain.has_value());
    CHECK(drain->kind() ==
          RuntimeFirewallDelayedTerminalOwner::DrainKind::coordinator);
    auto permit = harness.owner->
        prepare_preowned_continuation_finalization(timer_context);
    REQUIRE(permit.has_value());
    auto proof = drain->finish_coordinator_terminal();
    REQUIRE(proof.has_value());
    RuntimeFirewallLifecycleTerminal terminal;
    terminal.outcome = RuntimeFirewallLifecycleOutcome::shutdown;
    REQUIRE(harness.owner->complete_preowned_continuation(
        std::move(*permit),
        std::move(*proof),
        std::move(terminal)));

    CHECK_FALSE(harness.owner->active_context());
    REQUIRE(returned_terminal.has_value());
    CHECK(returned_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::shutdown);
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(returned_lease->token() == exact_token);
    CHECK(admission.owns(*returned_lease));
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall operation owner keeps an accepted inline terminal authoritative") {
    OwnerHarness harness;
    harness.run_oneshot_inline = true;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "inline-terminal-preowned");
    REQUIRE(lease);

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    auto completed = harness.owner->active_context();
    REQUIRE(completed);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/true));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);

    harness.throw_dispatch_attempt = true;
    CHECK_THROWS(harness.owner->launch_pending_successor());

    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(harness.owner->active_context());
    CHECK(harness.dispatch_calls == 2);
    CHECK(harness.drain_calls == 1);
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall operation owner shutdown discards pending successor lease") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "pending-shutdown-preowned");
    REQUIRE(lease);
    const auto token = lease->token();
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::start_from_stopped);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    auto completed = harness.owner->active_context();
    REQUIRE(completed);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/true));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);
    const auto* pending = harness.owner->pending_successor_state();
    REQUIRE(pending != nullptr);
    REQUIRE(pending->retained_mutation_lease);
    CHECK(pending->retained_mutation_lease->token() == token);
    CHECK(admission.owns(*pending->retained_mutation_lease));
    CHECK_FALSE(harness.timer_with_label(
                    "runtime-firewall-terminal-watchdog").cancelled);

    harness.owner->request_shutdown();
    harness.owner->cancel_pending_work();

    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(admission.active().has_value());
    CHECK(harness.timer_with_label(
              "runtime-firewall-terminal-watchdog").cancelled);
    const auto terminal = lifecycle.wait.try_get();
    REQUIRE(terminal.has_value());
    CHECK(terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::shutdown);
}

TEST_CASE("runtime firewall operation owner returns retained lease when its executor rejects the queue") {
    OwnerHarness harness;
    harness.capture_retained_mutation_lease = true;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "executor-reject-preowned");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto token = lease->token();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/true,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto context = harness.owner->active_context();
    REQUIRE(context);
    REQUIRE(context->retained_mutation_lease);

    harness.owner->shutdown_executor();
    CHECK_FALSE(harness.owner->enqueue_worker_with_retained_lease(
        context,
        harness.dispatched_claim,
        std::make_shared<const RuntimeFirewallWorkerAttemptInput>(),
        [](const RuntimeFirewallWorkerAttemptInput&,
           const RuntimeFirewallDelayedWorker::RunningClaim&)
            -> RuntimeFirewallWorkerAttemptResultPtr {
            return std::make_shared<
                const RuntimeFirewallWorkerAttemptResult>();
        }));

    CHECK_FALSE(context->retained_mutation_lease);
    REQUIRE(harness.returned_mutation_lease);
    CHECK(harness.returned_mutation_lease.get() == exact_lease);
    CHECK(harness.returned_mutation_lease->token() == token);
    CHECK(admission.owns(*harness.returned_mutation_lease));
    CHECK_FALSE(harness.owner->active_context());

    harness.returned_mutation_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall operation owner immediate queue throw publishes one exact terminal") {
    RuntimeFirewallRetryCoordinator coordinator;
    auto catalog = std::make_shared<PreparedNativeVpnCatalog>();
    catalog->runtime_generation = 77U;
    std::size_t terminal_calls = 0U;
    RuntimeFirewallOperationCompletion retained_terminal;

    const auto disposition = coordinator
        .start_immediate_operation_with_prepared_catalog_and_terminal(
            0U,
            77U,
            OwnedSnatRecovery{/*requested=*/true,
                              /*missing_observed=*/false},
            catalog,
            [](std::uint64_t) { return true; },
            [](RuntimeFirewallOperationClaim,
               OwnedSnatRecovery,
               PreparedNativeVpnCatalogPtr) {
                throw std::runtime_error("queue adapter rejected");
            },
            [&](RuntimeFirewallOperationCompletion terminal) noexcept {
                ++terminal_calls;
                retained_terminal = std::move(terminal);
            });

    CHECK(disposition ==
          RuntimeFirewallImmediateDisposition::handed_off);
    CHECK(terminal_calls == 1U);
    CHECK(retained_terminal.owned);
    CHECK(retained_terminal.rerun_requested);
    CHECK(retained_terminal.next_prepared_catalog == catalog);
    CHECK_FALSE(coordinator.retry_pending());
    CHECK(coordinator.owned_snat_recovery_pending());
}

TEST_CASE("runtime firewall operation owner immediate handoff has no retry timer") {
    OwnerHarness harness;
    harness.create_owner();
    auto domain = std::make_shared<TestDomainState>();
    auto catalog = std::make_shared<PreparedNativeVpnCatalog>();
    catalog->runtime_generation = 77U;
    catalog->schedule_catalog_refresh = false;
    OwnedSnatRecovery recovery;
    recovery.requested = true;

    const auto disposition = harness.owner->start_immediate(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        recovery,
        catalog,
        /*schedule_catalog_refresh=*/false,
        domain);

    CHECK(disposition ==
          RuntimeFirewallImmediateDisposition::handed_off);
    CHECK(harness.dispatch_calls == 1);
    CHECK(harness.dispatched_claim.attempt == 0U);
    CHECK(harness.dispatched_claim.runtime_generation == 77U);
    CHECK(harness.dispatched_recovery.requested);
    CHECK(harness.dispatched_catalog == catalog);
    CHECK_FALSE(harness.dispatched_schedule_catalog_refresh);
    REQUIRE(harness.owner->active_context());
    CHECK(harness.owner->active_context()->domain_state == domain);
    CHECK(harness.drain_calls == 0);
    CHECK(harness.timers.size() == 1U);
    CHECK(harness.timers.front().label ==
          "runtime-firewall-terminal-watchdog");

    harness.owner->terminate_before_worker(
        harness.owner->active_context(),
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::none,
        /*force_rerun=*/false);
    CHECK_FALSE(harness.owner->active_context());
}

TEST_CASE("runtime firewall operation owner immediate coalescing rejects domain inheritance") {
    OwnerHarness harness;
    harness.create_owner();
    auto first_domain = std::make_shared<TestDomainState>();
    auto second_domain = std::make_shared<TestDomainState>();
    REQUIRE(harness.owner->start_immediate(
                0U, 77U, {}, {}, true, first_domain) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto active = harness.owner->active_context();
    REQUIRE(active);

    OwnedSnatRecovery trailing;
    trailing.requested = true;
    const auto second = harness.owner->start_immediate(
        0U, 77U, trailing, {}, false, second_domain);
    CHECK(second == RuntimeFirewallImmediateDisposition::coalesced);
    CHECK(harness.owner->active_context().get() == active.get());
    CHECK(active->domain_state == first_domain);
    CHECK(active->domain_state != second_domain);
    CHECK(active->trailing_snat_recovery.requested);
    CHECK(active->force_successor);

    harness.owner->terminate_before_worker(
        active,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::none,
        /*force_rerun=*/false);
}

TEST_CASE("runtime firewall operation owner immediate watchdog drains rejected stale wake") {
    OwnerHarness harness;
    harness.runtime_current = false;
    harness.reject_control_post = true;
    harness.create_owner();
    auto domain = std::make_shared<TestDomainState>();

    const auto disposition = harness.owner->start_immediate(
        0U, 77U, {}, {}, true, domain);
    CHECK(disposition ==
          RuntimeFirewallImmediateDisposition::handed_off);
    CHECK(harness.dispatch_calls == 0);
    CHECK(harness.control_posts == 1);
    CHECK(harness.drain_calls == 0);
    REQUIRE(harness.owner->active_context());

    harness.reject_control_post = false;
    auto watchdog = harness.timer_with_label(
        "runtime-firewall-terminal-watchdog").callback;
    REQUIRE(watchdog);
    watchdog();
    CHECK(harness.drain_calls == 1);
    CHECK_FALSE(harness.owner->active_context());
    CHECK_FALSE(harness.coordinator.retry_pending());
}

TEST_CASE("runtime firewall operation owner immediate rejects before claim without watchdog") {
    OwnerHarness harness;
    harness.throw_repeating_schedule = true;
    harness.create_owner();
    auto domain = std::make_shared<TestDomainState>();

    const auto disposition = harness.owner->start_immediate(
        0U, 77U, {}, {}, true, domain);
    CHECK(disposition == RuntimeFirewallImmediateDisposition::rejected);
    CHECK(harness.dispatch_calls == 0);
    CHECK_FALSE(harness.coordinator.retry_pending());
    CHECK_FALSE(harness.owner->active_context());
}

TEST_CASE("runtime firewall operation owner immediate failure advances to attempt one after one second") {
    OwnerHarness harness;
    harness.create_owner();
    auto domain = std::make_shared<TestDomainState>();
    REQUIRE(harness.owner->start_immediate(
                0U, 77U, {}, {}, true, domain) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto failed = harness.owner->active_context();
    REQUIRE(failed);
    const auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        failed,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        completion.snat_recovery,
        completion.next_prepared_catalog,
        /*schedule_catalog_refresh=*/true));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(failed);

    REQUIRE(harness.owner->launch_pending_successor());
    const auto retry = harness.owner->active_context();
    REQUIRE(retry);
    const auto& timer = harness.timer_with_label(
        "runtime-firewall-retry");
    CHECK(timer.delay == std::chrono::seconds{1});
    auto callback = timer.callback;
    REQUIRE(callback);
    callback();
    CHECK(harness.dispatch_calls == 2);
    CHECK(harness.dispatched_claim.attempt == 1U);
    CHECK(harness.dispatched_claim.runtime_generation == 77U);

    harness.owner->terminate_before_worker(
        retry,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::none,
        /*force_rerun=*/false);
}

TEST_CASE("runtime firewall START retry keeps exact lifecycle policy") {
    OwnerHarness harness;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "start-retry-preowned");
    REQUIRE(lease);
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::start_from_stopped);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    CHECK_FALSE(harness.dispatched_schedule_catalog_refresh);

    const auto failed = harness.owner->active_context();
    REQUIRE(failed);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        failed,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(failed);

    REQUIRE(harness.owner->launch_pending_successor());
    const auto retry = harness.owner->active_context();
    REQUIRE(retry);
    CHECK(retry->lifecycle_kind ==
          RuntimeFirewallLifecycleKind::start_from_stopped);
    CHECK_FALSE(retry->successor_schedule_catalog_refresh);
    const auto& timer = harness.timer_with_label(
        "runtime-firewall-retry");
    CHECK(timer.delay == std::chrono::milliseconds{100});
    auto callback = timer.callback;
    REQUIRE(callback);
    callback();
    CHECK(harness.dispatch_calls == 2);
    CHECK(harness.dispatched_claim.attempt == 1U);
    CHECK_FALSE(harness.dispatched_schedule_catalog_refresh);

    harness.owner->terminate_before_worker(
        retry,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::none,
        /*force_rerun=*/false);
}

TEST_CASE("runtime firewall owner runs auxiliary tail only for its active context") {
    // The owner joins the executor on teardown, even if the wait times out.
    std::atomic<std::size_t> calls{0U};
    OwnerHarness harness;
    harness.create_owner();
    const auto domain = std::make_shared<TestDomainState>();
    REQUIRE(harness.owner->start_immediate(
                /*attempt=*/0U,
                /*runtime_generation=*/77U,
                {},
                {},
                /*schedule_catalog_refresh=*/true,
                domain) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    REQUIRE(harness.owner->enqueue_auxiliary(
        context,
        "test-lifecycle-tail",
        [&calls]() noexcept {
            calls.fetch_add(1U, std::memory_order_release);
        }));
    const auto deadline = std::chrono::steady_clock::now() +
        std::chrono::seconds{1};
    while (calls.load(std::memory_order_acquire) == 0U &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds{2});
    }
    CHECK(calls.load(std::memory_order_acquire) == 1U);

    CHECK_FALSE(harness.owner->enqueue_auxiliary(
        std::make_shared<RuntimeFirewallOperationContext>(),
        "foreign-lifecycle-tail",
        [] {}));
    harness.owner->request_shutdown();
    CHECK_FALSE(harness.owner->enqueue_auxiliary(
        context,
        "shutdown-lifecycle-tail",
        [] {}));
}

TEST_CASE("runtime firewall operation owner exhausts SNAT preparation into periodic maintenance") {
    constexpr std::size_t bounded_retry_count = 6U;
    CHECK(runtime_firewall_preworker_retry_required(
        /*snat_recovery_requested=*/true,
        /*native_vpn_catalog_policy=*/false,
        /*urltest_recovery_waiting=*/false,
        /*attempt=*/0U,
        bounded_retry_count));
    CHECK(runtime_firewall_preworker_retry_required(
        /*snat_recovery_requested=*/true,
        /*native_vpn_catalog_policy=*/false,
        /*urltest_recovery_waiting=*/false,
        /*attempt=*/bounded_retry_count,
        bounded_retry_count));
    CHECK(runtime_firewall_preworker_retry_required(
        /*snat_recovery_requested=*/true,
        /*native_vpn_catalog_policy=*/true,
        /*urltest_recovery_waiting=*/true,
        /*attempt=*/bounded_retry_count,
        bounded_retry_count));
    CHECK_FALSE(runtime_firewall_preworker_retry_required(
        /*snat_recovery_requested=*/false,
        /*native_vpn_catalog_policy=*/true,
        /*urltest_recovery_waiting=*/false,
        /*attempt=*/bounded_retry_count,
        bounded_retry_count));
    CHECK(should_run_periodic_owned_snat_firewall_recovery(
        /*routing_runtime_active=*/true,
        /*owned_snat_recovery_pending=*/true,
        /*runtime_retry_pending=*/false,
        /*netfilter_refresh_pending=*/false));

    OwnerHarness harness;
    harness.create_owner();
    OwnedSnatRecovery recovery;
    recovery.requested = true;
    auto domain = std::make_shared<TestDomainState>();
    REQUIRE(harness.owner->start_immediate(
                bounded_retry_count,
                77U,
                std::move(recovery),
                {},
                true,
                domain) ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto exhausted = harness.owner->active_context();
    REQUIRE(exhausted);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim);
    REQUIRE(completion.owned);
    CHECK(completion.rerun_requested);
    CHECK_FALSE(runtime_firewall_terminal_requests_successor(
        /*commit_ambiguous=*/false,
        completion.rerun_requested,
        /*independent_trailing_intent=*/false,
        /*suppress_coordinator_rerun=*/true));
    CHECK(runtime_firewall_terminal_requests_successor(
        /*commit_ambiguous=*/false,
        completion.rerun_requested,
        /*independent_trailing_intent=*/true,
        /*suppress_coordinator_rerun=*/true));

    REQUIRE(harness.owner->retain_pending_successor(
        exhausted,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*attempt=*/bounded_retry_count,
        /*runtime_generation=*/77U,
        std::move(completion.snat_recovery),
        std::move(completion.next_prepared_catalog),
        /*schedule_catalog_refresh=*/true));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(exhausted);
    REQUIRE(harness.owner->launch_pending_successor());
    CHECK(harness.owner->active_context());
    CHECK(harness.coordinator.retry_pending());
    const auto& maintenance =
        harness.timer_with_label("runtime-firewall-retry");
    CHECK(maintenance.delay == std::chrono::seconds{60});
    CHECK(harness.coordinator.owned_snat_recovery_pending());
    CHECK_FALSE(should_run_periodic_owned_snat_firewall_recovery(
        /*routing_runtime_active=*/true,
        /*owned_snat_recovery_pending=*/true,
        /*runtime_retry_pending=*/true,
        /*netfilter_refresh_pending=*/false));
    harness.owner->cancel_retry();
}

TEST_CASE("runtime firewall operation owner retains netfilter source only after immediate rejection") {
    constexpr std::uint8_t full = 1U;
    constexpr std::uint8_t nat = 2U;

    CHECK(retain_netfilter_refresh_reasons_after_immediate_disposition(
              nat,
              full,
              RuntimeFirewallImmediateDisposition::rejected,
              /*routing_runtime_active=*/true,
              /*shutdown_requested=*/false) ==
          static_cast<std::uint8_t>(full | nat));
    CHECK(retain_netfilter_refresh_reasons_after_immediate_disposition(
              nat,
              full,
              RuntimeFirewallImmediateDisposition::coalesced,
              /*routing_runtime_active=*/true,
              /*shutdown_requested=*/false) == nat);
    CHECK(retain_netfilter_refresh_reasons_after_immediate_disposition(
              nat,
              full,
              RuntimeFirewallImmediateDisposition::handed_off,
              /*routing_runtime_active=*/true,
              /*shutdown_requested=*/false) == nat);
    CHECK(retain_netfilter_refresh_reasons_after_immediate_disposition(
              0U,
              full,
              RuntimeFirewallImmediateDisposition::rejected,
              /*routing_runtime_active=*/false,
              /*shutdown_requested=*/false) == 0U);
    CHECK(retain_netfilter_refresh_reasons_after_immediate_disposition(
              0U,
              full,
              RuntimeFirewallImmediateDisposition::rejected,
              /*routing_runtime_active=*/true,
              /*shutdown_requested=*/true) == 0U);
}

TEST_CASE("runtime firewall operation owner coalesces one active transport") {
    OwnerHarness harness;
    harness.create_owner();

    harness.owner->schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {});
    const auto first = harness.owner->active_context();
    REQUIRE(first);
    CHECK(first->successor_attempt == 0U);
    CHECK(first->successor_runtime_generation == 77U);
    CHECK(harness.timers.size() == 1U);

    OwnedSnatRecovery trailing_recovery;
    trailing_recovery.requested = true;
    harness.owner->schedule(
        /*attempt=*/2U,
        /*runtime_generation=*/77U,
        std::move(trailing_recovery),
        {});
    CHECK(harness.owner->active_context().get() == first.get());
    CHECK(harness.timers.size() == 1U);
    CHECK(first->force_successor);
    CHECK(first->successor_attempt == 2U);
    CHECK(first->trailing_snat_recovery.requested);
    CHECK(first->successor_mode ==
          RuntimeFirewallOperationContext::SuccessorMode::
              defer_same_attempt);
}

TEST_CASE("runtime firewall operation owner schedules one startup-shaped recovery") {
    OwnerHarness current;
    current.create_owner();

    current.owner->schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        /*snat_recovery=*/{},
        /*prepared_catalog=*/{});
    REQUIRE(current.timers.size() == 1U);
    const auto current_callback = current.timers.front().callback;
    CHECK(current.timers.front().label == "runtime-firewall-retry");
    CHECK(current.timers.front().delay == std::chrono::seconds{1});

    // A second startup observation joins the active transport instead of
    // creating a competing timer.
    current.owner->schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        /*snat_recovery=*/{},
        /*prepared_catalog=*/{});
    CHECK(current.timers.size() == 1U);

    REQUIRE(current_callback);
    current_callback();
    CHECK(current.dispatch_calls == 1);
    CHECK(current.dispatched_claim.runtime_generation == 77U);
    CHECK(current.dispatched_claim.attempt == 1U);
    CHECK_FALSE(current.dispatched_recovery.requested);
    CHECK_FALSE(current.dispatched_catalog);

    OwnerHarness stale;
    stale.create_owner();
    stale.owner->schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        /*snat_recovery=*/{},
        /*prepared_catalog=*/{});
    REQUIRE(stale.timers.size() == 1U);
    const auto stale_callback = stale.timers.front().callback;
    REQUIRE(stale_callback);
    stale.runtime_current = false;
    stale_callback();
    CHECK(stale.dispatch_calls == 0);
}

TEST_CASE("runtime firewall operation owner preserves deferred attempt") {
    OwnerHarness harness;
    harness.create_owner();

    harness.owner->defer(
        /*attempt=*/4U,
        /*runtime_generation=*/77U,
        {},
        /*schedule_catalog_refresh=*/false,
        {});

    const auto context = harness.owner->active_context();
    REQUIRE(context);
    CHECK(context->queued_claim.attempt == 4U);
    CHECK(context->successor_attempt == 4U);
    CHECK_FALSE(context->successor_schedule_catalog_refresh);
    const auto& timer = harness.timer_with_label(
        "runtime-firewall-admission-retry");
    CHECK(timer.delay == std::chrono::seconds{1});
}

TEST_CASE("runtime firewall operation owner watchdog recovers rejected control wake") {
    OwnerHarness harness;
    harness.reject_control_post = true;
    harness.create_owner();
    harness.owner->schedule(0U, 77U, {}, {});
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    RuntimeFirewallOperationCompletion terminal;
    terminal.owned = true;
    context->terminal_owner->coordinator_terminal_sink()(
        std::move(terminal));
    CHECK(harness.control_posts == 1);
    CHECK_FALSE(context->drain_post_inflight.load());
    CHECK(harness.drain_calls == 0);

    harness.reject_control_post = false;
    harness.owner->arm_completion_watchdog(context);
    auto watchdog = harness.timer_with_label(
        "runtime-firewall-terminal-watchdog").callback;
    REQUIRE(watchdog);
    watchdog();
    CHECK(harness.drain_calls == 1);
    CHECK_FALSE(harness.owner->active_context());

    harness.owner->request_shutdown();
    harness.owner->request_shutdown();
    CHECK(harness.owner->shutdown_requested());
}

TEST_CASE("runtime firewall operation owner preserves a wake raised during control drain") {
    OwnerHarness harness;
    harness.retry_first_terminal_drain = true;
    harness.create_owner();
    harness.owner->schedule(0U, 77U, {}, {});
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    RuntimeFirewallOperationCompletion terminal;
    terminal.owned = true;
    context->terminal_owner->coordinator_terminal_sink()(
        std::move(terminal));

    CHECK(harness.control_posts == 2);
    CHECK(harness.drain_calls == 2);
    CHECK_FALSE(context->drain_post_inflight.load());
    CHECK_FALSE(harness.owner->active_context());
}

TEST_CASE("runtime firewall watchdog does not launch a promoted successor twice in one tick") {
    OwnerHarness harness;
    harness.reject_control_post = true;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "same-tick-successor-preowned");
    REQUIRE(lease);
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::start_from_stopped);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    auto watchdog = harness.timer_with_label(
        "runtime-firewall-terminal-watchdog").callback;
    REQUIRE(watchdog);

    harness.promote_successor_during_drain = true;
    harness.throw_oneshot_schedule = true;
    harness.owner->terminate_before_worker(
        completed,
        harness.dispatched_claim,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*force_rerun=*/true);
    CHECK(harness.drain_calls == 0);

    harness.reject_control_post = false;
    CHECK_NOTHROW(watchdog());
    CHECK(harness.promotion_retained);
    CHECK_FALSE(harness.promotion_eager_launch_result);
    CHECK(harness.owner->pending_successor());
    CHECK(harness.oneshot_schedule_calls == 1);

    harness.throw_oneshot_schedule = false;
    CHECK_NOTHROW(watchdog());
    CHECK(harness.oneshot_schedule_calls == 2);
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK(harness.owner->active_context());

    harness.owner.reset();
    CHECK_FALSE(admission.active().has_value());
    const auto terminal = lifecycle.wait.try_get();
    REQUIRE(terminal.has_value());
}

TEST_CASE("runtime firewall operation owner watchdog survives throwing wake and registration") {
    OwnerHarness harness;
    harness.throw_control_post = true;
    harness.create_owner();
    harness.owner->schedule(0U, 77U, {}, {});
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    RuntimeFirewallOperationCompletion terminal;
    terminal.owned = true;
    context->terminal_owner->coordinator_terminal_sink()(
        std::move(terminal));
    CHECK_FALSE(context->drain_post_inflight.load());
    CHECK(harness.drain_calls == 0);

    harness.throw_control_post = false;
    harness.throw_repeating_schedule = true;
    CHECK(harness.owner->arm_completion_watchdog(context));
    CHECK(harness.drain_calls == 1);
    CHECK_FALSE(harness.owner->active_context());
}

TEST_CASE("runtime firewall background successor starts a fresh publication after allocation retry") {
    OwnerHarness harness;
    harness.create_owner();
    harness.owner->schedule(0U, 77U, {}, {});
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    const auto exact_domain = completed->domain_state;
    REQUIRE(exact_domain);
    auto& previous = *std::dynamic_pointer_cast<TestDomainState>(exact_domain);
    previous.core_publication.prepared = true;
    previous.core_publication.committed = true;
    previous.publication_tail.mark_core_published();
    previous.publication_tail.mark_runtime_incident_tail_finished();
    harness.coordinator.cancel([&](int id) {
        for (auto& timer : harness.timers) {
            if (timer.id == id) timer.cancelled = true;
        }
    });

    OwnedSnatRecovery old_recovery;
    old_recovery.missing_observed = true;
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*attempt=*/1U,
        /*runtime_generation=*/76U,
        std::move(old_recovery),
        {},
        /*schedule_catalog_refresh=*/true));
    harness.owner->reset_if_active(completed);

    auto newer_catalog = std::make_shared<PreparedNativeVpnCatalog>();
    newer_catalog->runtime_generation = 77U;
    newer_catalog->schedule_catalog_refresh = false;
    OwnedSnatRecovery newer_recovery;
    newer_recovery.requested = true;
    harness.throw_domain_state_once = true;
    CHECK_NOTHROW(harness.owner->schedule(
        /*attempt=*/2U,
        /*runtime_generation=*/77U,
        std::move(newer_recovery),
        newer_catalog));
    // Allocation failure must retain the recovery/catalog intent, not fall
    // back to the completed terminal's prepared/finished flags.
    CHECK_FALSE(harness.throw_domain_state_once);
    CHECK(harness.owner->pending_successor());
    CHECK_FALSE(harness.owner->active_context());
    REQUIRE(harness.owner->launch_pending_successor());
    CHECK_FALSE(harness.owner->pending_successor());
    const auto launched = harness.owner->active_context();
    REQUIRE(launched);
    CHECK(launched->domain_state != exact_domain);
    const auto next = std::dynamic_pointer_cast<TestDomainState>(launched->domain_state);
    REQUIRE(next);
    CHECK_FALSE(next->core_publication.prepared);
    CHECK_FALSE(next->core_publication.committed);
    CHECK_FALSE(next->publication_tail.core_published());
    CHECK_FALSE(next->publication_tail.runtime_incident_tail_finished());
    CHECK(previous.core_publication.prepared);
    CHECK(previous.publication_tail.runtime_incident_tail_finished());
    CHECK(launched->successor_runtime_generation == 77U);
    CHECK(launched->prepared_native_vpn_catalog == newer_catalog);

    auto callback = harness.timer_with_label(
        "runtime-firewall-admission-retry").callback;
    REQUIRE(callback);
    callback();
    CHECK(harness.dispatch_calls == 1);
    CHECK(harness.dispatched_recovery.requested);
    CHECK(harness.dispatched_recovery.missing_observed);
    CHECK(harness.dispatched_catalog == newer_catalog);
}

TEST_CASE("runtime firewall operation owner drops stale catalog for newer catalog-less successor") {
    OwnerHarness harness;
    harness.create_owner();
    harness.owner->schedule(0U, 77U, {}, {});
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    const auto exact_domain = completed->domain_state;
    REQUIRE(exact_domain);
    harness.coordinator.cancel([&](int id) {
        for (auto& timer : harness.timers) {
            if (timer.id == id) timer.cancelled = true;
        }
    });

    auto stale_catalog = std::make_shared<PreparedNativeVpnCatalog>();
    stale_catalog->runtime_generation = 76U;
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry,
        /*attempt=*/1U,
        /*runtime_generation=*/76U,
        {},
        stale_catalog,
        /*schedule_catalog_refresh=*/false));
    harness.owner->reset_if_active(completed);

    harness.throw_domain_state_once = true;
    CHECK_NOTHROW(harness.owner->schedule(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        /*prepared_catalog=*/{}));
    CHECK_FALSE(harness.throw_domain_state_once);
    REQUIRE(harness.owner->pending_successor());
    REQUIRE(harness.owner->launch_pending_successor());
    CHECK_FALSE(harness.owner->pending_successor());
    const auto launched = harness.owner->active_context();
    REQUIRE(launched);
    CHECK(launched->domain_state != exact_domain);
    CHECK(launched->successor_runtime_generation == 77U);
    CHECK_FALSE(launched->prepared_native_vpn_catalog);
}

TEST_CASE("runtime firewall background retries never inherit completed publication flags") {
    for (const auto mode : {
             RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt,
             RuntimeFirewallOperationContext::SuccessorMode::reschedule_retry}) {
        OwnerHarness harness;
        harness.create_owner();
        auto previous = std::make_shared<TestDomainState>();
        REQUIRE(harness.owner->start_immediate(
                    0U, 77U, {}, {}, false, previous) ==
                RuntimeFirewallImmediateDisposition::handed_off);
        const auto completed = harness.owner->active_context();
        previous->core_publication.prepared = true;
        previous->publication_tail.mark_runtime_incident_tail_finished();
        const auto terminal = harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim, /*force_rerun=*/true);
        REQUIRE(terminal.owned);
        REQUIRE(harness.owner->retain_pending_successor(
            completed, mode, 0U, 77U,
            OwnedSnatRecovery{true, true}, {}, false));
        harness.owner->cancel_completion_watchdog();
        harness.owner->reset_if_active(completed);
        REQUIRE(harness.owner->launch_pending_successor());
        const auto next_context = harness.owner->active_context();
        REQUIRE(next_context);
        const auto next = std::dynamic_pointer_cast<TestDomainState>(
            next_context->domain_state);
        REQUIRE(next);
        CHECK(next != previous);
        CHECK_FALSE(next->core_publication.prepared);
        CHECK_FALSE(next->publication_tail.runtime_incident_tail_finished());
        auto callback = harness.timer_with_label(
            mode == RuntimeFirewallOperationContext::SuccessorMode::defer_same_attempt
                ? "runtime-firewall-admission-retry" : "runtime-firewall-retry").callback;
        callback();
        CHECK(harness.dispatch_calls == 2);
        CHECK(harness.dispatched_recovery.requested);
        CHECK(harness.dispatched_recovery.missing_observed);
        // The new terminal can end without another successor. Its exact
        // recovery inputs survived; the old publication remains untouched.
        harness.owner->terminate_before_worker(
            next_context, harness.dispatched_claim,
            RuntimeFirewallOperationContext::SuccessorMode::none, false);
        CHECK_FALSE(harness.coordinator.retry_pending());
        CHECK_FALSE(harness.owner->active_context());
        CHECK(previous->core_publication.prepared);
    }
}

TEST_CASE("runtime firewall operation owner watchdog pumps a worker checkpoint") {
    int checkpoint_pumps = 0;
    OwnerHarness harness;
    harness.create_owner();
    harness.owner->schedule(0U, 77U, {}, {});
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    context->pump_worker_checkpoint = [&checkpoint_pumps]() {
        ++checkpoint_pumps;
    };
    REQUIRE(harness.owner->arm_completion_watchdog(context));
    auto watchdog = harness.timer_with_label(
        "runtime-firewall-terminal-watchdog").callback;
    REQUIRE(watchdog);

    watchdog();
    CHECK(checkpoint_pumps == 1);
    CHECK(harness.owner->active_context() == context);
}

TEST_CASE("runtime firewall operation owner cancels a worker checkpoint from control shutdown drain") {
    // An active context can be cancelled again by the owner's destructor.
    int checkpoint_cancels = 0;
    OwnerHarness harness;
    harness.create_owner();
    harness.owner->schedule(0U, 77U, {}, {});
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    context->cancel_worker_checkpoint = [&checkpoint_cancels]() {
        ++checkpoint_cancels;
    };

    harness.owner->request_shutdown();
    harness.owner->request_shutdown();
    CHECK(harness.owner->shutdown_requested());
    CHECK(checkpoint_cancels == 0);

    harness.owner->pump_terminal_for_shutdown();
    CHECK(checkpoint_cancels == 1);
}

TEST_CASE("process STOP cleanup keeps its exact proof and lease through the shutdown pump") {
    OwnerHarness harness;
    harness.finalize_stop_cleanup_on_drain = true;
    // Suppress the normal worker wake so only the explicit shutdown pump can
    // consume the terminal, matching process cleanup after the event loop.
    harness.reject_control_post = true;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(admission, "process-stop-cleanup");
    REQUIRE(lease);
    auto* const exact_lease = lease.get();
    const auto exact_token = lease->token();
    std::optional<RuntimeFirewallLifecycleTerminal> returned_terminal;
    RuntimeFirewallOperationOwner::MutationLeasePtr returned_lease;

    RuntimeFirewallOperationOwner::PreownedTerminalContinuation
        continuation{
            [&](RuntimeFirewallLifecycleTerminal terminal,
                RuntimeFirewallOperationOwner::MutationLeasePtr exact)
                noexcept {
                returned_terminal.emplace(std::move(terminal));
                returned_lease = std::move(exact);
            }};
    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        {},
        RuntimeFirewallLifecycleKind::stop_cleanup,
        std::move(continuation));
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto context = harness.owner->active_context();
    REQUIRE(context);

    auto input = std::make_shared<RuntimeFirewallWorkerAttemptInput>();
    input->operation_kind =
        RuntimeFirewallWorkerOperationKind::stop_cleanup;
    input->transaction.operation_serial =
        harness.dispatched_claim.serial;
    input->transaction.runtime_generation = 77U;
    REQUIRE(harness.owner->enqueue_worker_with_retained_lease(
        context,
        harness.dispatched_claim,
        std::move(input),
        [](const RuntimeFirewallWorkerAttemptInput& input,
           const RuntimeFirewallDelayedWorker::RunningClaim&)
            -> RuntimeFirewallWorkerAttemptResultPtr {
            auto result =
                std::make_shared<RuntimeFirewallWorkerAttemptResult>();
            auto stop = std::make_shared<RuntimeStopCleanupResult>();
            stop->target.intent =
                RuntimeStopCleanupIntent::process_shutdown;
            stop->target.runtime_generation =
                input.transaction.runtime_generation;
            stop->target.cleanup_conntrack = false;
            stop->target.deactivate_resolver = true;
            stop->target.maximum_attempts = 3U;
            stop->attempts = 1U;
            stop->mutation_boundary_entered = true;
            stop->conntrack_cleanup_verified = true;
            stop->routing_cleanup_verified = true;
            stop->firewall_absence_verified = true;
            stop->resolver_deactivation_verified = true;
            result->operation_kind =
                RuntimeFirewallWorkerOperationKind::stop_cleanup;
            result->transaction.operation_serial =
                input.transaction.operation_serial;
            result->transaction.runtime_generation =
                input.transaction.runtime_generation;
            result->stop_cleanup = std::move(stop);
            return result;
        }));

    for (std::size_t attempt = 0U;
         attempt < 500U && !returned_terminal.has_value();
         ++attempt) {
        harness.owner->pump_terminal_for_shutdown();
        if (!returned_terminal.has_value()) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
    }

    REQUIRE(returned_terminal.has_value());
    CHECK(returned_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::verified_success);
    CHECK(returned_terminal->committed);
    CHECK_FALSE(returned_terminal->commit_ambiguous);
    CHECK(harness.stop_cleanup_drained_with_shutdown);
    CHECK(harness.stop_cleanup_result_verified);
    CHECK_FALSE(harness.owner->active_context());
    REQUIRE(returned_lease);
    CHECK(returned_lease.get() == exact_lease);
    CHECK(returned_lease->token() == exact_token);
    CHECK(admission.owns(*returned_lease));
    returned_lease.reset();
    CHECK_FALSE(admission.active().has_value());
}

TEST_CASE("runtime firewall late intent survives an already captured completion") {
    RuntimeFirewallOperationCompletion completion;
    completion.owned = true;
    auto old_catalog = std::make_shared<PreparedNativeVpnCatalog>();
    old_catalog->runtime_generation = 76U;
    completion.next_prepared_catalog = old_catalog;
    OwnedSnatRecovery trailing;
    trailing.requested = true;
    trailing.missing_observed = true;
    trailing.cleanup_snapshot = OwnedConntrackCleanupSnapshot{
        77U, 0x00ffU, {0x0101U}, {0x0101U}, false};

    auto newest_catalog = std::make_shared<PreparedNativeVpnCatalog>();
    newest_catalog->runtime_generation = 77U;
    PreparedNativeVpnCatalogPtr trailing_catalog = newest_catalog;

    REQUIRE(absorb_trailing_runtime_firewall_completion(
        completion, trailing, trailing_catalog));
    CHECK(completion.rerun_requested);
    CHECK(completion.snat_recovery.requested);
    CHECK(completion.snat_recovery.missing_observed);
    REQUIRE(completion.snat_recovery.cleanup_snapshot.has_value());
    CHECK(completion.snat_recovery.cleanup_snapshot->runtime_generation ==
          77U);
    CHECK_FALSE(trailing.requested);
    CHECK_FALSE(trailing.missing_observed);
    CHECK_FALSE(trailing.cleanup_snapshot.has_value());
    REQUIRE(completion.next_prepared_catalog);
    CHECK(completion.next_prepared_catalog->runtime_generation == 77U);
    CHECK_FALSE(trailing_catalog);
    CHECK_FALSE(absorb_trailing_runtime_firewall_completion(
        completion, trailing, trailing_catalog));

    completion.rerun_requested = false;
    auto stale_catalog = std::make_shared<PreparedNativeVpnCatalog>();
    stale_catalog->runtime_generation = 75U;
    trailing_catalog = stale_catalog;
    REQUIRE(absorb_trailing_runtime_firewall_completion(
        completion, trailing, trailing_catalog));
    CHECK(completion.rerun_requested);
    REQUIRE(completion.next_prepared_catalog);
    CHECK(completion.next_prepared_catalog->runtime_generation == 77U);
    CHECK_FALSE(trailing_catalog);
}

TEST_CASE("runtime firewall START route fence uses the bounded retry policy") {
    CHECK(runtime_firewall_start_retry_available(0U));
    CHECK(runtime_firewall_start_retry_available(1U));
    CHECK(runtime_firewall_start_retry_available(2U));
    CHECK_FALSE(runtime_firewall_start_retry_available(3U));
    CHECK_FALSE(runtime_firewall_start_retry_available(99U));
}

TEST_CASE("runtime firewall cold boot uses the typed START pipeline") {
    constexpr auto cold_boot =
        RuntimeFirewallLifecycleKind::cold_boot;
    CHECK(runtime_firewall_lifecycle_is_foreground(cold_boot));
    CHECK(runtime_firewall_lifecycle_is_cold_boot(cold_boot));
    CHECK_FALSE(runtime_firewall_lifecycle_is_start(cold_boot));
    CHECK(runtime_firewall_lifecycle_uses_start_pipeline(cold_boot));
    CHECK(runtime_firewall_lifecycle_activates_stopped_runtime(cold_boot));
    CHECK(runtime_firewall_lifecycle_uses_preowned_continuation(cold_boot));
    CHECK(runtime_firewall_lifecycle_requires_resolver(cold_boot));
    CHECK(runtime_firewall_lifecycle_uses_hot_retry(cold_boot));
}

TEST_CASE("runtime firewall STOP owns a preowned non-replaying lifecycle") {
    constexpr auto stop =
        RuntimeFirewallLifecycleKind::stop_cleanup;
    CHECK(runtime_firewall_lifecycle_is_foreground(stop));
    CHECK(runtime_firewall_lifecycle_is_stop_cleanup(stop));
    CHECK(runtime_firewall_lifecycle_uses_preowned_continuation(stop));
    CHECK_FALSE(runtime_firewall_lifecycle_uses_start_pipeline(stop));
    CHECK_FALSE(runtime_firewall_lifecycle_activates_stopped_runtime(stop));
    CHECK_FALSE(runtime_firewall_lifecycle_requires_resolver(stop));
    CHECK_FALSE(runtime_firewall_lifecycle_uses_hot_retry(stop));
}

TEST_CASE("runtime firewall config preapply uses bounded hot retry without resolver") {
    constexpr auto preapply =
        RuntimeFirewallLifecycleKind::config_preapply;
    CHECK(runtime_firewall_lifecycle_is_foreground(preapply));
    CHECK(runtime_firewall_lifecycle_is_preapply(preapply));
    CHECK_FALSE(runtime_firewall_lifecycle_is_config_generation(
        preapply));
    CHECK(runtime_firewall_lifecycle_uses_preowned_continuation(
        preapply));
    CHECK(runtime_firewall_lifecycle_uses_hot_retry(preapply));
    CHECK_FALSE(runtime_firewall_lifecycle_requires_resolver(preapply));
    for (const auto config_generation : {
             RuntimeFirewallLifecycleKind::
                 config_bootstrap_from_stopped,
             RuntimeFirewallLifecycleKind::config_candidate,
             RuntimeFirewallLifecycleKind::config_rollback}) {
        CHECK(runtime_firewall_lifecycle_is_config_generation(
            config_generation));
        CHECK(runtime_firewall_lifecycle_uses_preowned_continuation(
            config_generation));
        CHECK(runtime_firewall_lifecycle_uses_hot_retry(
            config_generation));
        CHECK(runtime_firewall_lifecycle_requires_resolver(
            config_generation));
    }
    constexpr auto bootstrap = RuntimeFirewallLifecycleKind::
        config_bootstrap_from_stopped;
    CHECK(runtime_firewall_lifecycle_is_config_candidate(bootstrap));
    CHECK(runtime_firewall_lifecycle_activates_stopped_runtime(
        bootstrap));
    CHECK_FALSE(runtime_firewall_lifecycle_is_start(bootstrap));
    CHECK_FALSE(runtime_firewall_lifecycle_is_config_candidate(
        RuntimeFirewallLifecycleKind::config_rollback));
    CHECK_FALSE(runtime_firewall_lifecycle_uses_preowned_continuation(
        RuntimeFirewallLifecycleKind::start_from_stopped));
    CHECK_FALSE(runtime_firewall_lifecycle_uses_preowned_continuation(
        RuntimeFirewallLifecycleKind::restart_active));
    CHECK(runtime_firewall_lifecycle_requires_resolver(
        RuntimeFirewallLifecycleKind::start_from_stopped));
    CHECK(runtime_firewall_lifecycle_requires_resolver(
        RuntimeFirewallLifecycleKind::restart_active));
    CHECK_FALSE(runtime_firewall_lifecycle_requires_resolver(
        RuntimeFirewallLifecycleKind::background));
    for (const auto urltest_generation : {
             RuntimeFirewallLifecycleKind::urltest_candidate,
             RuntimeFirewallLifecycleKind::urltest_rollback}) {
        CHECK(runtime_firewall_lifecycle_is_urltest_generation(
            urltest_generation));
        CHECK(runtime_firewall_lifecycle_uses_preowned_continuation(
            urltest_generation));
        CHECK(runtime_firewall_lifecycle_is_foreground(
            urltest_generation));
        CHECK_FALSE(runtime_firewall_lifecycle_requires_resolver(
            urltest_generation));
    }
    CHECK(runtime_firewall_lifecycle_is_urltest_candidate(
        RuntimeFirewallLifecycleKind::urltest_candidate));
    CHECK_FALSE(runtime_firewall_lifecycle_is_urltest_candidate(
        RuntimeFirewallLifecycleKind::urltest_rollback));
    CHECK(runtime_firewall_preapply_preworker_retry_available(0U));
    CHECK(runtime_firewall_preapply_preworker_retry_available(1U));
    CHECK(runtime_firewall_preapply_preworker_retry_available(2U));
    CHECK_FALSE(
        runtime_firewall_preapply_preworker_retry_available(3U));
    CHECK_FALSE(
        runtime_firewall_preapply_preworker_retry_available(99U));
}

TEST_CASE("runtime firewall START rollback handoff has a finite budget") {
    CHECK(runtime_firewall_start_rollback_handoff_retry_available(0U));
    CHECK(runtime_firewall_start_rollback_handoff_retry_available(1U));
    CHECK(runtime_firewall_start_rollback_handoff_retry_available(3U));
    CHECK_FALSE(
        runtime_firewall_start_rollback_handoff_retry_available(4U));
    CHECK_FALSE(
        runtime_firewall_start_rollback_handoff_retry_available(99U));
}

TEST_CASE("runtime firewall restart needs no resolver tail when no refresh is required") {
    CHECK(runtime_firewall_restart_resolver_initially_verified(
        RuntimeFirewallLifecycleKind::background,
        /*resolver_refresh_required=*/true,
        /*resolver_waits_for_firewall=*/true));
    CHECK(runtime_firewall_restart_resolver_initially_verified(
        RuntimeFirewallLifecycleKind::restart_active,
        /*resolver_refresh_required=*/false,
        /*resolver_waits_for_firewall=*/false));
    CHECK_FALSE(runtime_firewall_restart_resolver_initially_verified(
        RuntimeFirewallLifecycleKind::restart_active,
        /*resolver_refresh_required=*/false,
        /*resolver_waits_for_firewall=*/true));
    CHECK_FALSE(runtime_firewall_restart_resolver_initially_verified(
        RuntimeFirewallLifecycleKind::restart_active,
        /*resolver_refresh_required=*/true,
        /*resolver_waits_for_firewall=*/false));
    CHECK_FALSE(runtime_firewall_restart_resolver_initially_verified(
        RuntimeFirewallLifecycleKind::start_from_stopped,
        /*resolver_refresh_required=*/false,
        /*resolver_waits_for_firewall=*/false));
}

TEST_CASE("runtime firewall pending START transport exhaustion returns to a typed terminal") {
    OwnerHarness harness;
    harness.settle_transport_exhaustion = true;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "pending-transport-exhaustion");
    REQUIRE(lease);
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::start_from_stopped);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    const auto exact_domain = completed->domain_state;
    REQUIRE(exact_domain);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        OwnedSnatRecovery{
            /*requested=*/true,
            /*missing_observed=*/true},
        [] {
            auto catalog =
                std::make_shared<PreparedNativeVpnCatalog>();
            catalog->runtime_generation = 77U;
            catalog->schedule_catalog_refresh = false;
            return catalog;
        }(),
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);
    REQUIRE(harness.owner->pending_successor_state());
    CHECK(harness.owner->pending_successor_state()->domain_state ==
          exact_domain);

    harness.throw_oneshot_schedule_count = 4U;
    for (std::size_t rejection = 0U; rejection < 3U;
         ++rejection) {
        CHECK_FALSE(harness.owner->launch_pending_successor());
        CHECK(harness.owner->pending_successor());
        CHECK(harness.owner->pending_successor_state()->domain_state ==
              exact_domain);
        CHECK(admission.active().has_value());
        CHECK_FALSE(lifecycle.wait.try_get().has_value());
    }

    CHECK(harness.owner->launch_pending_successor());
    CHECK(harness.throw_oneshot_schedule_count == 0U);
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK(harness.drained_transport_exhausted);
    CHECK_FALSE(harness.owner->active_context());
    CHECK_FALSE(admission.active().has_value());
    REQUIRE(harness.drained_coordinator_completion.has_value());
    CHECK(harness.drained_coordinator_completion->rerun_requested);
    CHECK(harness.drained_coordinator_completion->snat_recovery.requested);
    CHECK(harness.drained_coordinator_completion->snat_recovery
              .missing_observed);
    REQUIRE(harness.drained_coordinator_completion
                ->next_prepared_catalog);
    CHECK(harness.drained_coordinator_completion
              ->next_prepared_catalog->runtime_generation == 77U);
    REQUIRE(harness.settled_transport_terminal.has_value());
    CHECK(harness.settled_transport_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::not_verified);
    CHECK_FALSE(harness.settled_transport_terminal->commit_ambiguous);
    CHECK(harness.settled_transport_terminal->transient);
    const auto lifecycle_terminal = lifecycle.wait.try_get();
    REQUIRE(lifecycle_terminal.has_value());
    CHECK(lifecycle_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::not_verified);
    CHECK(lifecycle_terminal->detail ==
          "foreground transport retry limit exhausted");
}

TEST_CASE("runtime firewall restart transport exhaustion detaches exact recovery to background") {
    OwnerHarness harness;
    harness.detach_restart_transport_recovery = true;
    harness.create_owner();
    RuntimeMutationAdmission admission;
    auto lease = acquire_test_lease(
        admission, "restart-transport-exhaustion");
    REQUIRE(lease);
    auto lifecycle = RuntimeFirewallLifecycleCompletion::create();

    auto start = harness.owner->start_immediate_preowned(
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        {},
        {},
        /*schedule_catalog_refresh=*/false,
        std::make_shared<TestDomainState>(),
        admission,
        std::move(lease),
        std::move(lifecycle.source),
        RuntimeFirewallLifecycleKind::restart_active);
    REQUIRE(start.disposition ==
            RuntimeFirewallImmediateDisposition::handed_off);
    const auto completed = harness.owner->active_context();
    REQUIRE(completed);
    const auto exact_domain = completed->domain_state;
    REQUIRE(exact_domain);
    auto completion =
        harness.coordinator.terminate_operation_for_resnapshot(
            harness.dispatched_claim,
            /*force_rerun=*/true);
    REQUIRE(completion.owned);

    OwnedSnatRecovery exact_recovery;
    exact_recovery.requested = true;
    exact_recovery.missing_observed = true;
    exact_recovery.cleanup_snapshot = OwnedConntrackCleanupSnapshot{
        77U, 0x00ffU, {0x0101U}, {0x0101U}, false};
    auto exact_catalog = std::make_shared<PreparedNativeVpnCatalog>();
    exact_catalog->runtime_generation = 77U;
    exact_catalog->schedule_catalog_refresh = false;
    REQUIRE(harness.owner->retain_pending_successor(
        completed,
        RuntimeFirewallOperationContext::SuccessorMode::
            defer_same_attempt,
        /*attempt=*/0U,
        /*runtime_generation=*/77U,
        std::move(exact_recovery),
        exact_catalog,
        /*schedule_catalog_refresh=*/false));
    harness.owner->cancel_completion_watchdog();
    harness.owner->reset_if_active(completed);
    REQUIRE(harness.owner->pending_successor_state());
    CHECK(harness.owner->pending_successor_state()->domain_state ==
          exact_domain);

    harness.throw_oneshot_schedule_count = 4U;
    for (std::size_t rejection = 0U; rejection < 3U;
         ++rejection) {
        CHECK_FALSE(harness.owner->launch_pending_successor());
        CHECK(harness.owner->pending_successor());
        CHECK(harness.owner->pending_successor_state()->domain_state ==
              exact_domain);
        CHECK(admission.active().has_value());
        CHECK_FALSE(lifecycle.wait.try_get().has_value());
    }

    CHECK(harness.owner->launch_pending_successor());
    CHECK(harness.throw_oneshot_schedule_count == 0U);
    CHECK(harness.detached_restart_recovery);
    CHECK(harness.detached_restart_launch_result);
    CHECK(harness.drain_calls == 1);
    // Four bounded foreground transport rejections plus the detached
    // background handoff which succeeds after the counter is exhausted.
    CHECK(harness.oneshot_schedule_calls == 5);
    CHECK(harness.timer_with_label(
              "runtime-firewall-terminal-watchdog").cancelled);
    CHECK_FALSE(harness.owner->pending_successor());
    CHECK_FALSE(admission.active().has_value());
    const auto foreground_terminal = lifecycle.wait.try_get();
    REQUIRE(foreground_terminal.has_value());
    CHECK(foreground_terminal->outcome ==
          RuntimeFirewallLifecycleOutcome::not_verified);
    CHECK(foreground_terminal->detail ==
          "restart transport retry limit exhausted");

    auto& admission_retry = harness.timer_with_label(
        "runtime-firewall-admission-retry");
    REQUIRE(admission_retry.callback);
    admission_retry.callback();
    CHECK(harness.dispatch_calls == 2);
    CHECK(harness.dispatched_lifecycle_kind ==
          RuntimeFirewallLifecycleKind::background);
    CHECK(harness.dispatched_schedule_catalog_refresh == false);
    CHECK(harness.dispatched_recovery.requested);
    CHECK(harness.dispatched_recovery.missing_observed);
    REQUIRE(harness.dispatched_recovery.cleanup_snapshot.has_value());
    CHECK(harness.dispatched_recovery.cleanup_snapshot
              ->runtime_generation == 77U);
    REQUIRE(harness.dispatched_catalog);
    CHECK(harness.dispatched_catalog->runtime_generation == 77U);
    CHECK_FALSE(harness.dispatched_catalog->schedule_catalog_refresh);
}

} // namespace
