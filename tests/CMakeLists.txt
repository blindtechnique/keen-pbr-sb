# A separate instrumented target keeps test-only netlink injection out of production.
add_executable(keen-pbr-intercept-tests
  test_main.cpp
  test_dns_tcp_reassembly.cpp
  test_domain_index.cpp
  test_intercept_processor.cpp
  test_l7_flow_buffer.cpp
  test_l7_crypto.cpp
  test_l7_quic.cpp
  test_l7_tls.cpp
  test_l7_http.cpp
  test_nfqueue.cpp
  test_nflog.cpp
  test_nfnetlink.cpp
  test_kernel_probe.cpp
  test_set_element_cache.cpp
  test_set_writer.cpp
  test_seqlock_ring.cpp
  test_intercept_snapshot.cpp
  test_intercept_lifecycle.cpp
  test_intercept_runtime.cpp
  test_intercept_cleanup.cpp
  test_set_reader.cpp
  test_conntrack_manager.cpp
  ../src/runtime/conntrack_manager.cpp
  ${KEEN_PBR_INTERCEPT_SOURCES}
  ../src/log/logger.cpp ../src/log/trace.cpp)
set_target_properties(keen-pbr-intercept-tests PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_compile_definitions(keen-pbr-intercept-tests PRIVATE KEEN_PBR3_TESTING)
target_include_directories(keen-pbr-intercept-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/third_party/doctest)
target_link_libraries(keen-pbr-intercept-tests PRIVATE keen-pbr-doh Threads::Threads fmt::fmt-header-only nlohmann_json::nlohmann_json)
keen_pbr_apply_project_options(keen-pbr-intercept-tests)
if(LIBATOMIC)
  target_link_libraries(keen-pbr-intercept-tests PRIVATE ${LIBATOMIC})
endif()
add_test(NAME keen-pbr-intercept-tests COMMAND keen-pbr-intercept-tests)
set_tests_properties(keen-pbr-intercept-tests PROPERTIES LABELS native TIMEOUT 90)

add_executable(keen-pbr-doh-tests
  test_main.cpp test_doh_client.cpp test_dns_balancer.cpp
  test_dns_client.cpp test_dns_wire.cpp test_doh_plan.cpp
  ../src/dns/dns_server.cpp ../src/dns/dns_router.cpp
  ../src/log/logger.cpp ../src/log/trace.cpp ../src/http/curl_runtime.cpp)
set_target_properties(keen-pbr-doh-tests PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(keen-pbr-doh-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/third_party/doctest)
target_link_libraries(keen-pbr-doh-tests PRIVATE keen-pbr-doh nlohmann_json::nlohmann_json)
keen_pbr_apply_project_options(keen-pbr-doh-tests)
find_package(Python3 COMPONENTS Interpreter REQUIRED)
# Discovery runs separately from CMake and may use a different Python.
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/doh-fixture-python.txt" CONTENT "${Python3_EXECUTABLE}\n")
add_test(NAME keen-pbr-doh-tests COMMAND ${Python3_EXECUTABLE}
  ${CMAKE_CURRENT_SOURCE_DIR}/run_doh_tls_fixture.py $<TARGET_FILE:keen-pbr-doh-tests>)
set_tests_properties(keen-pbr-doh-tests PROPERTIES LABELS native TIMEOUT 120)

add_executable(keen-pbr-tests
  test_main.cpp
  test_firewall_counter_evidence.cpp
  test_routing_firewall_evidence_view.cpp
  test_firewall_verifier.cpp
  test_firewall_runtime.cpp
  test_firewall_cleanup_absence.cpp
  test_meta_udp_443_activation_contract.cpp
  test_runtime_firewall_backend_transaction.cpp
  test_runtime_firewall_worker_operation.cpp
  test_runtime_firewall_terminal_owner.cpp
  test_runtime_firewall_operation_owner.cpp
  test_runtime_firewall_generation_input.cpp
  test_runtime_firewall_core_publication.cpp
  test_runtime_firewall_conntrack_tail_plan.cpp
  test_runtime_firewall_meta_tail_plan.cpp
  test_runtime_firewall_publication_tail_progress.cpp
  test_runtime_firewall_resolver_tail_plan.cpp
  test_runtime_firewall_lifecycle_resolver_attempt.cpp
  test_runtime_firewall_tail_effect_dispatch.cpp
  test_runtime_firewall_terminal_tail_plan.cpp
  test_runtime_resolver_publication.cpp
  test_runtime_cold_boot_publication.cpp
  test_internal_vpn_resolution_cache.cpp
  test_conntrack_cleanup_coordinator.cpp
  test_runtime_internal_vpn_lkg_store.cpp
  test_runtime_firewall_worker_attempt.cpp
  test_runtime_route_health_plan.cpp
  test_runtime_firewall_immediate_completion.cpp
  test_runtime_firewall_lifecycle_completion.cpp
  test_runtime_cold_boot_terminal_policy.cpp
  test_runtime_stop_cleanup_transaction.cpp
  test_ppe_deoffload.cpp
  test_system_auth_capability.cpp
  test_step_up.cpp
  test_rollback_availability.cpp
  test_package_footprint.cpp
  test_nfqws_config_migration.cpp
  ../src/util/nfqws_config_migration.cpp
  test_nfqws_runtime_state.cpp
  ../src/util/nfqws_runtime_state.cpp
  test_nfqws_runtime_contract.cpp
  ../src/runtime/nfqws_runtime_contract.cpp
  test_component_transaction_journal.cpp
  ../src/update/component_transaction_journal.cpp
  test_component_capture.cpp
  ../src/update/component_capture.cpp
  test_component_opkg_metadata.cpp
  ../src/update/component_opkg_metadata.cpp
  test_nfqws_script_effects.cpp
  ../src/update/nfqws_script_effects.cpp
  test_component_feed_index.cpp
  ../src/update/component_feed_index.cpp
  test_component_ipk_store.cpp
  ../src/update/component_ipk_store.cpp
  test_component_package_transaction.cpp
  ../src/update/component_package_transaction.cpp
  test_component_boot_recovery.cpp
  ../src/update/component_boot_recovery.cpp
  test_targeted_probe_admission.cpp
  test_ttl_bypass.cpp
  test_nftables_builder.cpp
  test_iptables_builder.cpp
  test_cron.cpp
  test_addr_spec.cpp
  test_base64.cpp
  test_bounded_operation_admission.cpp
  test_dnsmasq_gen.cpp
  test_dns_rule_servers.cpp
  test_dnsmasq_access_policy.cpp
  test_dnsmasq_helper_packages.cpp
  test_dns_txt_client.cpp
  test_dns_server.cpp
  test_test_routing.cpp
  test_keenetic_dns.cpp
  test_keenetic_dns_firewall_lifecycle_policy.cpp
  test_keenetic_dns_refresh_coordinator.cpp
  test_resolver_stream_coordinator.cpp
  test_ndms_interface_inventory.cpp
  test_internal_vpn_server_resolver.cpp
  test_ndms_vpn_server_service.cpp
  test_internal_vpn_service_resolver.cpp
  test_ndms_interface_management.cpp
  test_ndms_native_allocator_fence.cpp
  test_ndms_native_writer_lease.cpp
  test_ndms_native_storage_path.cpp
  test_ndms_native_observation_store.cpp
  test_ndms_native_create_policy.cpp
  test_ndms_native_import_baseline.cpp
  test_ndms_native_import_executor.cpp
  test_ndms_native_cooperative_import.cpp
  test_ndms_native_cooperative_delete.cpp
  test_ndms_native_tombstone_forget.cpp
  test_ndms_native_fresh_import_preflight.cpp
  test_ndms_native_config_dependencies.cpp
  test_ndms_native_import_readiness.cpp
  test_ndms_native_import_startup_recovery.cpp
  test_ndms_native_import_request.cpp
  test_ndms_native_import_transport.cpp
  test_ndms_native_exact_mutation_transport.cpp
  test_ndms_native_import_wal.cpp
  test_ndms_native_import_recovery_observation.cpp
  test_ndms_native_import_recovery_lease.cpp
  test_ndms_native_ownership_store.cpp
  test_ndms_native_inventory_projection.cpp
  test_ndms_native_import_recovery_plan.cpp
  test_ndms_native_import_recovery_dispatch.cpp
  test_ndms_native_import_forward_plan.cpp
  test_ndms_native_import_recovery_probe.cpp
  test_ndms_native_direct_observation.cpp
  test_ndms_native_delete_wal.cpp
  test_chacha20poly1305.cpp
  test_ndms_native_secret_snapshot.cpp
  test_ndms_native_secret_redaction.cpp
  test_ndms_native_interface_delete.cpp
  test_ndms_native_tunnel_removal.cpp
  test_ndms_native_ownership_reconcile.cpp
  test_ndms_native_remove_policy.cpp
  test_ndms_native_target_evidence.cpp
  test_ndms_native_management_preflight.cpp
  test_ndms_native_mutation_plan.cpp
  test_ndms_native_import_response.cpp
  test_ndms_native_reconcile_barrier.cpp
  test_ndms_native_tunnel_import.cpp
  test_ndms_rci_observation.cpp
  test_ndms_rci_restorable_snapshot.cpp
  test_dns_probe_server.cpp
  test_list_set_usage.cpp
  test_exit_address_check.cpp
  test_routing_http_probe.cpp
  test_list_service.cpp
  test_cache_manager_durability.cpp
  test_ipc_control_service.cpp
  test_control_protocol.cpp
  test_status_command.cpp
  test_resolver_fallback.cpp
  test_list_parser.cpp
  test_list_preview.cpp
  test_route_rule_retirement.cpp
  test_list_source_decoder.cpp
  test_list_streamer.cpp
  test_srs_decoder.cpp
  test_http_client.cpp
  test_interface_probe.cpp
  test_interface_probe_execution.cpp
  test_config_validation.cpp
  test_config_validation_complete_metadata.cpp
  test_config_passthrough.cpp
  test_config_store.cpp
  test_catalog_setup_planner.cpp
  test_nfqws_list_match.cpp
  test_config_writer.cpp
  test_subscription_fetch_policy.cpp
  test_subscription_import_plan.cpp
  test_subscription_transport_naming.cpp
  test_subscription_store.cpp
  test_subscription_refresh.cpp
  test_subscription_backup.cpp
  test_backup_subscriptions.cpp
  test_subscription_notices.cpp
  test_sing_box_install_policy.cpp
  test_sing_box_install_observation.cpp
  test_sing_box_release_plan.cpp
  test_sing_box_installer.cpp
  test_sing_box_transport_pause.cpp
  test_sing_box_install_steps.cpp
  test_dependency_analysis.cpp
  test_outbound_delete.cpp
  test_list_delete_planner.cpp
  test_routing_state.cpp
  test_route_failure_policy.cpp
  test_route_failure_policy_firewall.cpp
  test_raw_rtnetlink_codec.cpp
  test_runtime_routing_exact_owner.cpp
  test_runtime_routing_operation_owner.cpp
  test_runtime_routing_transaction.cpp
  test_runtime_interface_inventory.cpp
  test_api_ndms_names.cpp
  test_api_ndms_native_delete.cpp
  test_api_ndms_native_import.cpp
  test_api_ndms_native_tombstone_forget.cpp
  test_api_runtime_interfaces.cpp
  test_api_runtime_inventory.cpp
  test_api_diagnostic_tasks.cpp
  test_api_dependency_analysis.cpp
  test_connection_query.cpp
  test_connection_history.cpp
  test_conntrack_event_monitor.cpp
  test_conntrack_manager.cpp
  test_idle_stall_detector.cpp
  test_idle_stall_supervisor.cpp
  test_udp_call_affinity.cpp
  test_interface_traffic_cadence.cpp
  test_interface_traffic_sampler.cpp
  test_interface_uptime_anchor.cpp
  test_periodic_task_metrics.cpp
  test_scheduler.cpp
  test_daemon_link_contract.cpp
  test_api_status_events.cpp
  test_api_dns_test.cpp
  test_api_logs.cpp
  test_service_process_restart.cpp
  test_api_remote_access.cpp
  test_api_transports.cpp
  test_api_subscriptions.cpp
  test_api_operation_errors.cpp
  test_api_config_validation_json.cpp
  test_api_registry_check.cpp
  test_api_transport_exit_check.cpp
  test_openapi_runtime_contracts.cpp
  test_update_version.cpp
  test_package_process.cpp
  test_nfqws_edit_state.cpp
  test_doctor.cpp
  test_api_test_routing.cpp
  test_api_rule_counters.cpp
  test_api_auth.cpp
  test_observer.cpp
  test_config_history.cpp
  test_dns_client_scope.cpp
  test_traffic_and_ipv6.cpp
  test_api_config.cpp
  test_backup_restore.cpp
  test_persistent_snapshot.cpp
  test_backup_restore_journal.cpp
  test_restore_transaction.cpp
  test_recovery_coordinator.cpp
  test_recover_persistent_state.cpp
  test_maintenance_lock.cpp
  test_update_lock_protocol.cpp
  test_rescue_update.cpp
  test_ssh_boot_guard.cpp
  test_rescue_integrity.cpp
  test_update_download_transport.cpp
  test_api_static.cpp
  test_resolver_health.cpp
  test_rule_edit.cpp
  test_runtime_resolver_generation_snapshot.cpp
  test_resolver_stream_attempt_owner.cpp
  test_system_resolver_hook.cpp
  test_system_info.cpp
  test_network_routes.cpp
  test_netlink_errors.cpp
  test_fib_lookup.cpp
  test_differential_probe.cpp
  test_probe_candidates.cpp
  test_host_coverage.cpp
  test_entry_review.cpp
  test_tunnel_probe_review.cpp
  test_tunnel_probe_review_view.cpp
  test_log_follower.cpp
  test_nfqws_log_reader.cpp
  test_list_shrink_guard.cpp
  test_tunnel_candidate_scan.cpp
  test_scan_tunnel_candidates.cpp
  test_nfqws_scan_source.cpp
  test_tunnel_probe_automation.cpp
  test_tunnel_probe_task.cpp
  test_firewall_contract.cpp
  test_nfqws_config.cpp
  test_nfqws_file_writer.cpp
  test_nfqws_rotator_state.cpp
  test_nfqws_strategy_assets.cpp
  test_nfqws_validator.cpp
  test_safe_exec.cpp
  test_ndmc.cpp
  test_trace_logging.cpp
  test_interface_monitor.cpp
  test_status_stream.cpp
  test_lifecycle_operation.cpp
  test_list_refresh_task.cpp
  test_runtime_state_machine.cpp
  test_runtime_state_store.cpp
  test_router_info_cache.cpp
  test_router_info_metadata.cpp
  test_router_local_metrics.cpp
  test_urltest_manager.cpp
  test_port_spec_util.cpp
  test_policy_rule.cpp
  test_policy_rule_evidence.cpp
  test_routing_policy_evidence_view.cpp
  test_route_table.cpp
  test_pid_file.cpp
  test_crash_diagnostics.cpp
  ../src/config/config.cpp
  ../src/daemon/config_store.cpp
  ../src/api/router_info_cache.cpp
  ../src/api/router_info_metadata.cpp
  ../src/api/router_local_metrics.cpp
  ../src/daemon/daemon_core.cpp
  ../src/daemon/conntrack_cleanup_coordinator.cpp
  ../src/daemon/idle_stall_supervisor.cpp
  ../src/daemon/daemon_runtime.cpp
  ../src/daemon/daemon_intercept.cpp
  ../src/daemon/daemon_tunnel_probe.cpp
  ../src/daemon/daemon_resolver.cpp
  ../src/daemon/runtime_resolver_generation_snapshot.cpp
  ../src/daemon/resolver_stream_attempt_owner.cpp
  ../src/daemon/keenetic_dns_refresh_coordinator.cpp
  ../src/daemon/resolver_stream_coordinator.cpp
  ../src/daemon/runtime_firewall_backend_transaction.cpp
  ../src/daemon/runtime_firewall_immediate_completion.cpp
  ../src/daemon/runtime_firewall_lifecycle_completion.cpp
  ../src/daemon/runtime_firewall_lifecycle_resolver_attempt.cpp
  ../src/daemon/runtime_firewall_generation_input.cpp
  ../src/daemon/runtime_firewall_core_publication.cpp
  ../src/daemon/runtime_firewall_conntrack_tail_plan.cpp
  ../src/daemon/runtime_firewall_meta_tail_plan.cpp
  ../src/daemon/runtime_firewall_resolver_tail_plan.cpp
  ../src/daemon/runtime_firewall_terminal_tail_plan.cpp
  ../src/daemon/runtime_resolver_publication.cpp
  ../src/daemon/runtime_cold_boot_publication.cpp
  ../src/daemon/internal_vpn_resolution_cache.cpp
  ../src/daemon/runtime_internal_vpn_lkg_store.cpp
  ../src/daemon/runtime_firewall_operation_owner.cpp
  ../src/daemon/runtime_firewall_worker_attempt.cpp
  ../src/daemon/runtime_route_health_plan.cpp
  ../src/daemon/daemon_api.cpp
  ../src/daemon/daemon_dns_probe.cpp
  ../src/setup/catalog_setup_planner.cpp
  ../src/nfqws/list_match.cpp
  ../src/config/config_writer.cpp
  ../src/config/subscription_fetch_policy.cpp
  ../src/config/subscription_import_plan.cpp
  ../src/config/subscription_transport_naming.cpp
  ../src/config/subscription_store.cpp
  ../src/config/subscription_refresh.cpp
  ../src/config/subscription_backup.cpp
  ../src/log/nfqws_log_maintenance.cpp
  ../src/util/last_command_failure.cpp
  ../src/backup/persistent_snapshot.cpp
  ../src/backup/restore_journal.cpp
  ../src/backup/restore_transaction.cpp
  ../src/backup/recovery_coordinator.cpp
  ../src/cmd/recover_persistent_state.cpp
  ../src/update/maintenance_lock.cpp
  ../src/update/rollback_availability.cpp
  ../src/update/sing_box_install_policy.cpp
  ../src/update/sing_box_install_observation.cpp
  ../src/update/sing_box_release_plan.cpp
  ../src/update/sing_box_installer.cpp
  ../src/update/sing_box_transport_pause.cpp
  ../src/update/sing_box_install_steps.cpp
  ../src/update/package_footprint.cpp
  ../src/config/dependency_analysis.cpp
  ../src/config/outbound_delete.cpp
  ../src/config/list_delete_planner.cpp
  ../src/crash/crash_diagnostics.cpp
  ../src/config/routing_state.cpp
  ../src/firewall/iptables_verifier.cpp
  ../src/firewall/nftables_verifier.cpp
  ../src/firewall/firewall_verifier.cpp
  ../src/firewall/rule_counter_evidence.cpp
  ../src/firewall/firewall.cpp
  ../src/firewall/firewall_runtime.cpp
  ../src/firewall/port_spec_util.cpp
  ../src/firewall/nftables.cpp
  ../src/firewall/nft_batch_pipe.cpp
  ../src/firewall/iptables.cpp
  ../src/firewall/ppe_deoffload.cpp
  ../src/firewall/ttl_bypass.cpp
  ../src/keenetic/ndms_lockout_policy.cpp
  ../src/keenetic/ndms_lockout_policy_production.cpp
  ../src/api/system_auth_capability.cpp
  ../src/api/step_up.cpp
  ../src/api/auth_runtime.cpp
  ../src/firewall/ipset_restore_pipe.cpp
  ../src/log/logger.cpp
  ../src/log/notification_state.cpp
  test_notification_state.cpp
  ../src/log/trace.cpp
  ../src/dns/dnsmasq_gen.cpp
  ../src/dns/dnsmasq_access_policy.cpp
  ../src/dns/dns_query_log_maintenance.cpp
  ../src/dns/dns_txt_client.cpp
  ../src/dns/dns_router.cpp
  ../src/dns/dns_server.cpp
  ../src/dns/keenetic_dns.cpp
  ../src/daemon/system_resolver_hook.cpp
  ../src/dns/dns_probe_server.cpp
  ../src/cache/cache_manager.cpp
  ../src/lists/list_source_decoder.cpp
  ../src/ipc/ipc_control_service.cpp
  ../src/ipc/control_protocol.cpp
  ../src/ipc/control_client.cpp
  ../src/ipc/resolver_fallback.cpp
  ../src/connections/conntrack_event_monitor.cpp
  ../src/runtime/conntrack_manager.cpp
  ../src/runtime/interface_traffic_cadence.cpp
  ../src/runtime/interface_traffic_sampler.cpp
  ../src/runtime/interface_uptime_anchor.cpp
  ../src/runtime/periodic_task_metrics.cpp
  ../src/lists/ipset.cpp
  ../src/lists/kernel_set_tester.cpp
  ../src/lists/list_shrink_guard.cpp
  ../src/lists/list_streamer.cpp
  ../src/lists/list_set_usage.cpp
  ../src/lists/srs_decoder.cpp
  ../src/config/list_parser.cpp
  ../src/lists/list_preview.cpp
  ../src/cmd/test_routing.cpp
  ../src/cmd/status.cpp
  ../src/daemon/list_service.cpp
  ../src/daemon/pid_file.cpp
  ../src/daemon/resolver_health.cpp
  ../src/daemon/resolver_sync_state_machine.cpp
  ../src/daemon/runtime_state_store.cpp
  ../src/daemon/scheduler.cpp
  ../src/http/http_client.cpp
  ../src/api/update_version.cpp
  ../src/http/http_transport.cpp
  ../src/update/download_transport.cpp
  ../src/http/curl_runtime.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_interface_resource.cpp
  ../src/keenetic/ndms_interface_resource_production.cpp
  ../src/keenetic/ndms_http_config_resource.cpp
  ../src/keenetic/ndms_http_config_resource_production.cpp
  ../src/keenetic/ndms_http_service_config.cpp
  ../src/keenetic/ndms_http_config_projection.cpp
  ../src/keenetic/ndms_http_config_projection_production.cpp
  ../src/keenetic/ndms_version_resource.cpp
  ../src/keenetic/ndms_version_resource_production.cpp
  ../src/keenetic/ndms_version_projection.cpp
  ../src/keenetic/ndms_version_projection_production.cpp
  ../src/keenetic/ndms_interface_inventory.cpp
  ../src/keenetic/ndms_catalog_cache.cpp
  ../src/keenetic/ndms_catalog_cache_production.cpp
  ../src/keenetic/ndms_running_config_resource.cpp
  ../src/keenetic/ndms_running_config_resource_production.cpp
  ../src/keenetic/internal_vpn_server_resolver.cpp
  ../src/keenetic/ndms_vpn_server_service.cpp
  ../src/keenetic/ndms_vpn_server_service_cache.cpp
  ../src/keenetic/ndms_vpn_server_service_cache_production.cpp
  ../src/keenetic/internal_vpn_service_resolver.cpp
  ../src/keenetic/internal_vpn_ingress_resolver.cpp
  ../src/keenetic/ndms_interface_management.cpp
  ../src/keenetic/ndms_native_allocator_fence.cpp
  ../src/keenetic/ndms_native_writer_lease.cpp
  ../src/keenetic/ndms_native_observation_store.cpp
  ../src/keenetic/ndms_native_create_policy.cpp
  ../src/keenetic/ndms_native_import_baseline.cpp
  ../src/keenetic/ndms_native_import_executor.cpp
  ../src/keenetic/ndms_native_cooperative_import.cpp
  ../src/keenetic/ndms_native_cooperative_delete.cpp
  ../src/keenetic/ndms_native_tombstone_forget.cpp
  ../src/keenetic/ndms_native_fresh_import_preflight.cpp
  ../src/keenetic/ndms_native_config_dependencies.cpp
  ../src/keenetic/ndms_native_import_readiness.cpp
  ../src/keenetic/ndms_native_import_startup_recovery.cpp
  ../src/keenetic/ndms_native_import_request.cpp
  ../src/keenetic/ndms_native_import_transport.cpp
  ../src/keenetic/ndms_native_exact_mutation_transport.cpp
  ../src/keenetic/ndms_native_import_wal.cpp
  ../src/keenetic/ndms_native_import_recovery_observation.cpp
  ../src/keenetic/ndms_native_import_recovery_lease.cpp
  ../src/keenetic/ndms_native_ownership_store.cpp
  ../src/keenetic/ndms_native_inventory_projection.cpp
  ../src/keenetic/ndms_native_import_recovery_plan.cpp
  ../src/keenetic/ndms_native_import_recovery_dispatch.cpp
  ../src/keenetic/ndms_native_import_forward_plan.cpp
  ../src/keenetic/ndms_native_import_recovery_probe.cpp
  ../src/keenetic/ndms_native_import_recovery_revision.cpp
  ../src/keenetic/ndms_native_direct_observation.cpp
  ../src/keenetic/ndms_native_delete_wal.cpp
  ../src/keenetic/ndms_native_delete_wal_store.cpp
  ../src/crypto/chacha20poly1305.cpp
  ../src/keenetic/ndms_native_secret_snapshot.cpp
  ../src/keenetic/ndms_native_secret_redaction.cpp
  # Deliberately test-only: production CMake does not link this mutation
  # primitive or the operator wrapper.
  ../src/keenetic/ndms_native_interface_delete.cpp
  ../src/keenetic/ndms_native_interface_read_production.cpp
  ../src/keenetic/ndms_native_tunnel_removal.cpp
  ../src/keenetic/ndms_native_ownership_reconcile.cpp
  ../src/keenetic/ndms_native_remove_policy.cpp
  ../src/keenetic/ndms_native_target_evidence.cpp
  ../src/keenetic/ndms_native_import_wal_store.cpp
  ../src/keenetic/ndms_native_management_preflight.cpp
  ../src/keenetic/ndms_native_mutation_plan.cpp
  ../src/keenetic/ndms_native_import_response.cpp
  ../src/keenetic/ndms_native_reconcile_barrier.cpp
  ../src/keenetic/ndms_native_tunnel_import.cpp
  ../src/keenetic/ndms_wireguard_identity.cpp
  ../src/keenetic/ndms_rci_observation.cpp
  ../src/keenetic/ndms_rci_restorable_snapshot.cpp
  ../src/health/url_tester.cpp
  ../src/health/circuit_breaker.cpp
  ../src/health/interface_probe.cpp
  ../src/health/exit_address_check.cpp
  ../src/health/routing_http_probe.cpp
  ../src/health/differential_probe.cpp
  ../src/health/probe_candidates.cpp
  ../src/health/host_coverage.cpp
  ../src/health/entry_review.cpp
  ../src/health/tunnel_probe_review.cpp
  ../src/health/log_follower.cpp
  ../src/health/nfqws_scan_source.cpp
  ../src/health/tunnel_probe_automation.cpp
  ../src/health/probe_ip.cpp
  ../src/health/tunnel_probe_task.cpp
  ../src/health/probe_registry.cpp
  ../src/health/tunnel_probe_report.cpp
  ../src/health/tunnel_candidate_scan.cpp
  ../src/cmd/scan_tunnel_candidates.cpp
  ../src/firewall/firewall_contract.cpp
  ../src/api/handler_transport_exit_check.cpp
  ../src/health/routing_health_checker.cpp
  ../src/routing/firewall_state.cpp
  ../src/routing/urltest_manager.cpp
  ../src/routing/netlink.cpp
  ../src/routing/raw_rtnetlink_codec.cpp
  ../src/routing/fib_lookup.cpp
  ../src/routing/policy_rule_evidence.cpp
  ../src/routing/interface_monitor.cpp
  ../src/util/blocking_executor.cpp
  ../src/util/base64.cpp
  ../src/util/firewall_backend_utils.cpp
  ../src/util/ipv6_support.cpp
  ../src/util/network_routes.cpp
  ../src/util/nfqws_config.cpp
  ../src/util/nfqws_file_writer.cpp
  ../src/util/nfqws_rotator_state.cpp
  ../src/util/nfqws_cdn.cpp
  ../src/util/nfqws_strategy_assets.cpp
  ../src/util/nfqws_validator.cpp
  ../src/util/system_info.cpp
  ../src/util/traced_mutex.cpp
  ../src/runtime/lifecycle_operation.cpp
  ../src/runtime/list_refresh_task.cpp
  ../src/runtime/meta_udp_443_activation_contract.cpp
  ../src/runtime/runtime_state_machine.cpp
  ../src/routing/policy_rule.cpp
  ../src/routing/route_table.cpp
  ../src/routing/runtime_routing_operation_owner.cpp
  ../src/routing/runtime_routing_transaction.cpp
  ../src/routing/routing_verifier.cpp
  ../src/routing/target.cpp
)

# Keep the production exact route/rule backend independently buildable. This
# target covers the raw codec, the combined transaction and its sole owner
# without relinking the daemon/API monolith.
add_executable(keen-pbr-runtime-routing-exact-tests
  test_main.cpp
  test_policy_rule_evidence.cpp
  test_raw_rtnetlink_codec.cpp
  test_runtime_routing_transaction.cpp
  test_runtime_routing_exact_owner.cpp
  test_runtime_routing_operation_owner.cpp
  ../src/routing/policy_rule_evidence.cpp
  ../src/routing/netlink.cpp
  ../src/routing/raw_rtnetlink_codec.cpp
  ../src/routing/policy_rule.cpp
  ../src/routing/route_table.cpp
  ../src/routing/runtime_routing_operation_owner.cpp
  ../src/routing/runtime_routing_transaction.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-runtime-routing-exact-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_compile_definitions(
  keen-pbr-runtime-routing-exact-tests PRIVATE KEEN_PBR3_TESTING
)
target_include_directories(keen-pbr-runtime-routing-exact-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
  ${LIBNL_INCLUDE_DIRS}
  ${LIBNL_ROUTE_INCLUDE_DIRS}
)
target_link_libraries(keen-pbr-runtime-routing-exact-tests PRIVATE
  PkgConfig::LIBNL
  PkgConfig::LIBNL_ROUTE
  fmt::fmt-header-only
  Threads::Threads
)
keen_pbr_apply_project_options(keen-pbr-runtime-routing-exact-tests)
add_test(
  NAME keen-pbr-runtime-routing-exact-tests
  COMMAND keen-pbr-runtime-routing-exact-tests
)

# Keep immutable cache-generation and ListStreamer snapshot invariants in a
# small target. It avoids relinking the daemon/API test binary for focused
# cache lifetime and GC race checks.
add_executable(keen-pbr-cache-generation-tests
  test_main.cpp
  test_list_parser.cpp
  test_list_refresh_task.cpp
  test_cache_manager_durability.cpp
  test_list_streamer.cpp
  test_list_service.cpp
  test_list_shrink_guard.cpp
  ../src/cache/cache_manager.cpp
  ../src/lists/list_source_decoder.cpp
  ../src/config/config.cpp
  ../src/config/config_writer.cpp
  ../src/config/list_parser.cpp
  ../src/daemon/list_service.cpp
  ../src/runtime/list_refresh_task.cpp
  ../src/http/http_client.cpp
  ../src/http/http_transport.cpp
  ../src/http/curl_runtime.cpp
  ../src/lists/list_shrink_guard.cpp
  ../src/lists/list_streamer.cpp
  ../src/lists/srs_decoder.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-cache-generation-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_compile_definitions(
  keen-pbr-cache-generation-tests PRIVATE KEEN_PBR3_TESTING
)
target_include_directories(keen-pbr-cache-generation-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(keen-pbr-cache-generation-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET}
  PkgConfig::ZLIB
  Threads::Threads
)
target_compile_options(keen-pbr-cache-generation-tests PRIVATE
  -ffunction-sections -fdata-sections)
keen_pbr_apply_project_options(keen-pbr-cache-generation-tests)
target_link_options(keen-pbr-cache-generation-tests PRIVATE
  -Wl,--gc-sections -Wl,--no-export-dynamic)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-cache-generation-tests PRIVATE stdc++fs)
endif()
add_test(
  NAME keen-pbr-cache-generation-tests
  COMMAND keen-pbr-cache-generation-tests
)

# Keep the secret-bearing native WG/AWG import transaction boundary
# independently buildable. It has no daemon, API route or router dependency.
set(_keen_pbr_saved_try_compile_target_type
    "${CMAKE_TRY_COMPILE_TARGET_TYPE}")
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
foreach(_probe IN ITEMS
    ndms_native_exact_mutation_mint
    ndms_native_exact_mutation_backend
    ndms_native_exact_mutation_authority
    ndms_native_interface_read_command)
  set(_probe_result
      "KEEN_PBR_COMPILE_NEGATIVE_${_probe}")
  unset(${_probe_result} CACHE)
  try_compile(
    ${_probe_result}
    "${CMAKE_CURRENT_BINARY_DIR}/compile-negative/${_probe}"
    "${CMAKE_CURRENT_SOURCE_DIR}/compile_negative/${_probe}.cpp"
    CMAKE_FLAGS
      "-DCMAKE_CXX_STANDARD=17"
      "-DCMAKE_CXX_STANDARD_REQUIRED=ON"
      "-DCMAKE_CXX_EXTENSIONS=OFF"
    OUTPUT_VARIABLE _probe_output)
  if(${_probe_result})
    message(FATAL_ERROR
      "production boundary probe ${_probe} unexpectedly compiled")
  endif()
  unset(${_probe_result} CACHE)
endforeach()
if(_keen_pbr_saved_try_compile_target_type STREQUAL "")
  unset(CMAKE_TRY_COMPILE_TARGET_TYPE)
else()
  set(CMAKE_TRY_COMPILE_TARGET_TYPE
      "${_keen_pbr_saved_try_compile_target_type}")
endif()
unset(_keen_pbr_saved_try_compile_target_type)
unset(_probe_result)
unset(_probe_output)

add_executable(keen-pbr-native-tunnel-import-tests
  test_main.cpp
  test_ndms_native_allocator_fence.cpp
  test_ndms_native_writer_lease.cpp
  test_ndms_native_storage_path.cpp
  test_ndms_native_observation_store.cpp
  test_ndms_native_create_policy.cpp
  test_ndms_native_import_baseline.cpp
  test_ndms_native_import_executor.cpp
  test_ndms_native_cooperative_import.cpp
  test_ndms_native_cooperative_delete.cpp
  test_ndms_native_tombstone_forget.cpp
  test_ndms_native_fresh_import_preflight.cpp
  test_ndms_native_config_dependencies.cpp
  test_ndms_native_import_readiness.cpp
  test_ndms_native_import_startup_recovery.cpp
  test_ndms_native_import_request.cpp
  test_ndms_native_import_transport.cpp
  test_ndms_native_exact_mutation_transport.cpp
  test_ndms_native_import_wal.cpp
  test_ndms_native_import_recovery_observation.cpp
  test_ndms_native_import_recovery_lease.cpp
  test_ndms_native_ownership_store.cpp
  test_ndms_native_inventory_projection.cpp
  test_ndms_native_import_recovery_plan.cpp
  test_ndms_native_import_recovery_dispatch.cpp
  test_ndms_native_import_forward_plan.cpp
  test_ndms_native_import_recovery_probe.cpp
  test_ndms_native_direct_observation.cpp
  test_ndms_native_delete_wal.cpp
  test_chacha20poly1305.cpp
  test_ndms_native_secret_snapshot.cpp
  test_ndms_native_secret_redaction.cpp
  test_ndms_native_interface_delete.cpp
  test_ndms_native_tunnel_removal.cpp
  test_ndms_native_ownership_reconcile.cpp
  test_ndms_native_remove_policy.cpp
  test_ndms_native_target_evidence.cpp
  test_ndms_native_import_wal_store.cpp
  test_ndms_native_mutation_plan.cpp
  test_ndms_native_import_response.cpp
  test_ndms_native_reconcile_barrier.cpp
  test_ndms_native_tunnel_import.cpp
  ../src/keenetic/ndms_native_allocator_fence.cpp
  ../src/keenetic/ndms_native_writer_lease.cpp
  ../src/keenetic/ndms_native_observation_store.cpp
  ../src/keenetic/ndms_native_create_policy.cpp
  ../src/keenetic/ndms_native_import_baseline.cpp
  ../src/keenetic/ndms_native_import_executor.cpp
  ../src/keenetic/ndms_native_cooperative_import.cpp
  ../src/keenetic/ndms_native_cooperative_delete.cpp
  ../src/keenetic/ndms_native_tombstone_forget.cpp
  ../src/keenetic/ndms_native_fresh_import_preflight.cpp
  ../src/keenetic/ndms_native_config_dependencies.cpp
  ../src/keenetic/ndms_native_import_readiness.cpp
  ../src/keenetic/ndms_native_import_startup_recovery.cpp
  ../src/keenetic/ndms_native_import_request.cpp
  ../src/keenetic/ndms_native_import_transport.cpp
  ../src/keenetic/ndms_native_exact_mutation_transport.cpp
  ../src/keenetic/ndms_native_import_wal.cpp
  ../src/keenetic/ndms_native_import_recovery_observation.cpp
  ../src/keenetic/ndms_native_import_recovery_lease.cpp
  ../src/keenetic/ndms_native_ownership_store.cpp
  ../src/keenetic/ndms_native_inventory_projection.cpp
  ../src/keenetic/ndms_native_import_recovery_plan.cpp
  ../src/keenetic/ndms_native_import_recovery_dispatch.cpp
  ../src/keenetic/ndms_native_import_forward_plan.cpp
  ../src/keenetic/ndms_native_import_recovery_probe.cpp
  ../src/keenetic/ndms_native_import_recovery_revision.cpp
  ../src/keenetic/ndms_native_direct_observation.cpp
  ../src/keenetic/ndms_native_delete_wal.cpp
  ../src/keenetic/ndms_native_delete_wal_store.cpp
  ../src/crypto/chacha20poly1305.cpp
  ../src/keenetic/ndms_native_secret_snapshot.cpp
  ../src/keenetic/ndms_native_secret_redaction.cpp
  ../src/keenetic/ndms_native_interface_delete.cpp
  ../src/keenetic/ndms_native_tunnel_removal.cpp
  ../src/keenetic/ndms_native_ownership_reconcile.cpp
  ../src/keenetic/ndms_native_remove_policy.cpp
  ../src/keenetic/ndms_native_target_evidence.cpp
  ../src/keenetic/ndms_native_import_wal_store.cpp
  ../src/keenetic/ndms_native_mutation_plan.cpp
  ../src/keenetic/ndms_native_import_response.cpp
  ../src/keenetic/ndms_native_reconcile_barrier.cpp
  ../src/config/config_writer.cpp
  ../src/keenetic/ndms_native_tunnel_import.cpp
  ../src/keenetic/ndms_wireguard_identity.cpp
  ../src/keenetic/ndms_interface_inventory.cpp
  ../src/http/http_client.cpp
  ../src/http/http_transport.cpp
  ../src/update/maintenance_lock.cpp
)
set_target_properties(keen-pbr-native-tunnel-import-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_compile_definitions(
  keen-pbr-native-tunnel-import-tests PRIVATE KEEN_PBR3_TESTING
)
target_include_directories(keen-pbr-native-tunnel-import-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(keen-pbr-native-tunnel-import-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET}
  PkgConfig::ZLIB
)
keen_pbr_apply_project_options(keen-pbr-native-tunnel-import-tests)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND
   CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(
    keen-pbr-native-tunnel-import-tests PRIVATE stdc++fs)
endif()
add_test(
  NAME keen-pbr-native-tunnel-import-tests
  COMMAND keen-pbr-native-tunnel-import-tests
)

# Keep the direct, read-only NDMS mutation observer independently runnable.
# The larger native target may be intentionally red while another mutation
# slice is in progress; this target has no daemon, API or mutation backend and
# performs no real router calls because its only test transport is injected.
add_executable(keen-pbr-native-direct-observation-tests
  test_main.cpp
  test_ndms_native_direct_observation.cpp
  ../src/keenetic/ndms_native_direct_observation.cpp
  ../src/keenetic/ndms_native_import_recovery_revision.cpp
  ../src/keenetic/ndms_native_target_evidence.cpp
  ../src/keenetic/ndms_native_secret_redaction.cpp
  ../src/keenetic/ndms_wireguard_identity.cpp
  ../src/keenetic/ndms_interface_inventory.cpp
  ../src/http/http_client.cpp
  ../src/http/http_transport.cpp
)
set_target_properties(keen-pbr-native-direct-observation-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_compile_definitions(
  keen-pbr-native-direct-observation-tests PRIVATE KEEN_PBR3_TESTING
)
target_include_directories(keen-pbr-native-direct-observation-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(keen-pbr-native-direct-observation-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET}
  PkgConfig::ZLIB
)
keen_pbr_apply_project_options(keen-pbr-native-direct-observation-tests)
add_test(
  NAME keen-pbr-native-direct-observation-tests
  COMMAND keen-pbr-native-direct-observation-tests
)

# Keep runtime mutation admission independently buildable. The contract is
# intentionally header-only and does not need the daemon or kernel backends.
add_executable(keen-pbr-runtime-mutation-admission-tests
  test_main.cpp
  test_runtime_mutation_admission.cpp
)
set_target_properties(keen-pbr-runtime-mutation-admission-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(keen-pbr-runtime-mutation-admission-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(keen-pbr-runtime-mutation-admission-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  Threads::Threads
)
keen_pbr_apply_project_options(keen-pbr-runtime-mutation-admission-tests)
add_test(
  NAME keen-pbr-runtime-mutation-admission-tests
  COMMAND keen-pbr-runtime-mutation-admission-tests
)

# Keep conntrack cleanup retry ownership independently buildable. Physical
# deletion and mutation admission remain in the existing runtime firewall
# owner; this target proves only exact remainder, coalescing and timer policy.
add_executable(keen-pbr-conntrack-cleanup-coordinator-tests
  test_main.cpp
  test_conntrack_cleanup_coordinator.cpp
  ../src/daemon/conntrack_cleanup_coordinator.cpp
)
set_target_properties(keen-pbr-conntrack-cleanup-coordinator-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-conntrack-cleanup-coordinator-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-conntrack-cleanup-coordinator-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-conntrack-cleanup-coordinator-tests)
add_test(
  NAME keen-pbr-conntrack-cleanup-coordinator-tests
  COMMAND keen-pbr-conntrack-cleanup-coordinator-tests
)

# Keep idle forwarded-flow cadence, scope identity and single-flight ownership
# independently buildable. Conntrack observation and physical mutation remain
# in Daemon and the existing typed runtime firewall owner.
add_executable(keen-pbr-idle-stall-supervisor-tests
  test_main.cpp
  test_idle_stall_detector.cpp
  test_idle_stall_supervisor.cpp
  ../src/daemon/idle_stall_supervisor.cpp
)
set_target_properties(keen-pbr-idle-stall-supervisor-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-idle-stall-supervisor-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-idle-stall-supervisor-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-idle-stall-supervisor-tests)
add_test(
  NAME keen-pbr-idle-stall-supervisor-tests
  COMMAND keen-pbr-idle-stall-supervisor-tests
)

# Keep the package-rescue suite independently buildable. It intentionally has
# no daemon/API dependencies, so recovery invariants remain testable even when
# an unrelated in-progress backend change temporarily breaks the monolithic
# unit-test target.
add_executable(keen-pbr-rescue-tests
  test_main.cpp
  test_rescue_update.cpp
  test_ssh_boot_guard.cpp
  test_rescue_integrity.cpp
  test_rollback_availability.cpp
  test_package_footprint.cpp
  test_component_boot_recovery.cpp
  ../src/update/rollback_availability.cpp
  ../src/update/package_footprint.cpp
  ../src/update/component_boot_recovery.cpp
)
set_target_properties(keen-pbr-rescue-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(keen-pbr-rescue-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_compile_definitions(keen-pbr-rescue-tests PRIVATE
  KEEN_PBR_RESCUE_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-update.sh"
  KEEN_PBR_RESCUE_STARTUP_GUARD_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-startup-guard.sh"
  KEEN_PBR_SSH_BOOT_GUARD_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/ssh-boot-guard.sh"
  KEEN_PBR_UPDATE_LOCK_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/update-lock.sh"
  KEEN_PBR_PORTABLE_STAT_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/portable-stat.sh"
  KEEN_PBR_TRANSPORT_INIT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/init.d/S79transport-manager"
  KEEN_PBR_INSTALL_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/install.sh"
  KEEN_PBR_POSTINST_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/postinst"
  KEEN_PBR_POSTRM_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/postrm"
)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-rescue-tests PRIVATE stdc++fs)
endif()
add_test(NAME keen-pbr-rescue-tests COMMAND keen-pbr-rescue-tests)

# External component capture/IPK recovery without starting services, invoking a
# real package manager or linking the daemon/API test suite.
add_executable(keen-pbr-component-recovery-tests EXCLUDE_FROM_ALL
  test_main.cpp
  test_component_capture.cpp
  test_component_opkg_metadata.cpp
  test_component_package_transaction.cpp
  test_nfqws_script_effects.cpp
  test_component_ipk_store.cpp
  test_component_feed_index.cpp
  test_component_transaction_journal.cpp
  test_component_boot_recovery.cpp
  test_package_footprint.cpp
  ../src/update/component_capture.cpp
  ../src/update/component_package_transaction.cpp
  ../src/update/component_opkg_metadata.cpp
  ../src/update/component_ipk_store.cpp
  ../src/update/nfqws_script_effects.cpp
  ../src/update/component_feed_index.cpp
  ../src/update/component_transaction_journal.cpp
  ../src/update/component_boot_recovery.cpp
  ../src/update/package_footprint.cpp
  ../src/config/config_writer.cpp
)
set_target_properties(keen-pbr-component-recovery-tests PROPERTIES
  CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(keen-pbr-component-recovery-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/third_party/doctest ${CMAKE_SOURCE_DIR}/include)
target_compile_definitions(keen-pbr-component-recovery-tests PRIVATE KEEN_PBR3_TESTING)
target_link_libraries(keen-pbr-component-recovery-tests PRIVATE
  nlohmann_json::nlohmann_json fmt::fmt-header-only PkgConfig::ZLIB Threads::Threads)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-component-recovery-tests PRIVATE stdc++fs)
endif()
keen_pbr_apply_project_options(keen-pbr-component-recovery-tests)
# Manual EXCLUDE_FROM_ALL aggregate; its cases also run in keen-pbr-tests.
# Like the routing-list and list-query aggregates, build/run it explicitly.

# Keep the asynchronous Keenetic DNS coordinator independently buildable.
# This exercises its concurrency and generation-fence contract without
# relinking the large daemon test binary on a Windows bind mount.
add_executable(keen-pbr-keenetic-dns-refresh-tests
  test_main.cpp
  test_config_reload_coordinator.cpp
  test_keenetic_dns_firewall_lifecycle_policy.cpp
  test_keenetic_dns_refresh_coordinator.cpp
  test_keenetic_dns_refresh_transaction.cpp
  ../src/daemon/keenetic_dns_refresh_coordinator.cpp
  ../src/runtime/periodic_task_metrics.cpp
  ../src/util/blocking_executor.cpp
  ../src/util/traced_mutex.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
)
set_target_properties(keen-pbr-keenetic-dns-refresh-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
# Как и у admission-цели: `test_config_reload_coordinator.cpp` доходит до
# `config.hpp` и сгенерированного `api_types.hpp`, которому нужен nlohmann.
target_include_directories(keen-pbr-keenetic-dns-refresh-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(keen-pbr-keenetic-dns-refresh-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  Threads::Threads
)
keen_pbr_apply_project_options(keen-pbr-keenetic-dns-refresh-tests)
add_test(
  NAME keen-pbr-keenetic-dns-refresh-tests
  COMMAND keen-pbr-keenetic-dns-refresh-tests
)

# Pull-only task diagnostics: exercise actual timerfd and registry/API projection
# without linking the daemon or the unrelated HTTP/authentication stack.
add_executable(keen-pbr-background-task-diagnostics-tests
  test_main.cpp
  test_periodic_task_metrics.cpp
  test_scheduler.cpp
  scheduler_fd_diagnostic_test_stubs.cpp
  ../src/runtime/periodic_task_metrics.cpp
  ../src/daemon/scheduler.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-background-task-diagnostics-tests PROPERTIES
  CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_compile_definitions(keen-pbr-background-task-diagnostics-tests PRIVATE
  KEEN_PBR3_TESTING KEEN_PBR_TASK_DIAGNOSTICS_FOCUSED)
target_include_directories(keen-pbr-background-task-diagnostics-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
  ${LIBNL_INCLUDE_DIRS} ${LIBNL_ROUTE_INCLUDE_DIRS})
target_link_libraries(keen-pbr-background-task-diagnostics-tests PRIVATE
  nlohmann_json::nlohmann_json fmt::fmt-header-only Threads::Threads)
if(WITH_API)
  target_sources(keen-pbr-background-task-diagnostics-tests PRIVATE
    test_api_diagnostic_tasks.cpp
    ../src/api/handler_diagnostic_tasks.cpp
    ../src/api/handler_runtime_inventory.cpp
    ../src/api/health_response.cpp
    ../src/api/status_stream.cpp
    ../src/api/sse_broadcaster.cpp
    ../src/runtime/lifecycle_operation.cpp)
  target_compile_definitions(keen-pbr-background-task-diagnostics-tests PRIVATE WITH_API)
  target_link_libraries(keen-pbr-background-task-diagnostics-tests PRIVATE httplib::httplib)
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-background-task-diagnostics-tests PRIVATE stdc++fs)
endif()
target_compile_options(keen-pbr-background-task-diagnostics-tests PRIVATE
  -ffunction-sections -fdata-sections)
target_link_options(keen-pbr-background-task-diagnostics-tests PRIVATE
  -Wl,--gc-sections -Wl,--no-export-dynamic)
keen_pbr_apply_project_options(keen-pbr-background-task-diagnostics-tests)
add_test(NAME keen-pbr-background-task-diagnostics-tests
  COMMAND keen-pbr-background-task-diagnostics-tests)

# Keep the router overview's RCI cache independently buildable. These tests
# exercise cold-load single-flight, event invalidation and failure retry.
# The real netlink adapter and SSE broadcaster are included without linking
# the daemon/API server or performing RCI requests.
add_executable(keen-pbr-router-info-cache-tests
  test_main.cpp
  test_router_info_cache.cpp
  test_router_info_metadata.cpp
  test_router_local_metrics.cpp
  test_interface_monitor.cpp
  ../src/routing/interface_monitor.cpp
  ../src/api/router_info_cache.cpp
  ../src/api/router_info_metadata.cpp
  ../src/api/router_local_metrics.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-router-info-cache-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(keen-pbr-router-info-cache-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(keen-pbr-router-info-cache-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only PkgConfig::LIBNL PkgConfig::LIBNL_ROUTE
  Threads::Threads
)
target_compile_definitions(keen-pbr-router-info-cache-tests PRIVATE KEEN_PBR3_TESTING)
if(WITH_API)
  target_sources(keen-pbr-router-info-cache-tests PRIVATE
    test_status_stream.cpp
    ../src/api/status_stream.cpp
    ../src/api/sse_broadcaster.cpp)
  target_compile_definitions(keen-pbr-router-info-cache-tests PRIVATE WITH_API)
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-router-info-cache-tests PRIVATE stdc++fs)
endif()
keen_pbr_apply_project_options(keen-pbr-router-info-cache-tests)
add_test(
  NAME keen-pbr-router-info-cache-tests
  COMMAND keen-pbr-router-info-cache-tests
)

# Keep the sensitive running-config resource independently buildable. These
# tests prove single-flight publication, semantic unchanged detection,
# invalidation epochs and LKG without HTTP, daemon or API dependencies.
add_executable(keen-pbr-ndms-running-config-resource-tests
  test_main.cpp
  test_ndms_running_config_resource.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_running_config_resource.cpp
  ../src/keenetic/ndms_vpn_server_service.cpp
  ../src/keenetic/ndms_vpn_server_service_cache.cpp
)
set_target_properties(
  keen-pbr-ndms-running-config-resource-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-ndms-running-config-resource-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-ndms-running-config-resource-tests PRIVATE
  nlohmann_json::nlohmann_json
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-ndms-running-config-resource-tests)
add_test(
  NAME keen-pbr-ndms-running-config-resource-tests
  COMMAND keen-pbr-ndms-running-config-resource-tests
)

# Keep the passive interface raw owner independently buildable. These tests
# cover single-flight publication, semantic generations, LKG and invalidation
# without HTTP, daemon or API dependencies.
add_executable(keen-pbr-ndms-interface-resource-tests
  test_main.cpp
  test_ndms_interface_resource.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_interface_resource.cpp
  ../src/keenetic/ndms_catalog_cache.cpp
  ../src/keenetic/ndms_interface_inventory.cpp
  ../src/keenetic/ndms_wireguard_identity.cpp
)
set_target_properties(
  keen-pbr-ndms-interface-resource-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-ndms-interface-resource-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-ndms-interface-resource-tests PRIVATE
  nlohmann_json::nlohmann_json
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-ndms-interface-resource-tests)
add_test(
  NAME keen-pbr-ndms-interface-resource-tests
  COMMAND keen-pbr-ndms-interface-resource-tests
)

# Keep the structured HTTP-config owner and its independent service/lockout
# projections buildable without daemon, API or HTTP production dependencies.
add_executable(keen-pbr-ndms-http-config-resource-tests
  test_main.cpp
  test_ndms_http_config_resource.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_http_config_resource.cpp
  ../src/keenetic/ndms_http_service_config.cpp
  ../src/keenetic/ndms_http_config_projection.cpp
  ../src/keenetic/ndms_lockout_policy.cpp
)
set_target_properties(
  keen-pbr-ndms-http-config-resource-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-ndms-http-config-resource-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-ndms-http-config-resource-tests PRIVATE
  nlohmann_json::nlohmann_json
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-ndms-http-config-resource-tests)
add_test(
  NAME keen-pbr-ndms-http-config-resource-tests
  COMMAND keen-pbr-ndms-http-config-resource-tests
)

# Keep /show/version's shared raw owner and independent firmware/facts
# projections buildable without daemon, API or HTTP production dependencies.
add_executable(keen-pbr-ndms-version-resource-tests
  test_main.cpp
  test_ndms_version_resource.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_version_resource.cpp
  ../src/keenetic/ndms_version_projection.cpp
)
set_target_properties(
  keen-pbr-ndms-version-resource-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-ndms-version-resource-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-ndms-version-resource-tests PRIVATE
  nlohmann_json::nlohmann_json
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-ndms-version-resource-tests)
add_test(
  NAME keen-pbr-ndms-version-resource-tests
  COMMAND keen-pbr-ndms-version-resource-tests
)

# Keep the resolver hook handoff independently buildable. These tests cover
# exact attempt/epoch correlation and terminal ownership without relinking the
# daemon-wide suite on the Windows bind mount.
add_executable(keen-pbr-resolver-stream-tests
  test_main.cpp
  test_resolver_stream_coordinator.cpp
  ../src/daemon/resolver_stream_coordinator.cpp
  ../src/util/blocking_executor.cpp
  ../src/util/traced_mutex.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
)
set_target_properties(keen-pbr-resolver-stream-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(keen-pbr-resolver-stream-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(keen-pbr-resolver-stream-tests PRIVATE
  fmt::fmt-header-only
  Threads::Threads
)
keen_pbr_apply_project_options(keen-pbr-resolver-stream-tests)
add_test(
  NAME keen-pbr-resolver-stream-tests
  COMMAND keen-pbr-resolver-stream-tests
)

# Keep candidate resolver generation independently buildable. This target
# proves that hashing consumes only the explicit immutable candidate input,
# without constructing Daemon or a live CacheManager. CacheManager's snapshot
# methods remain a link dependency of ListStreamer.
add_executable(keen-pbr-runtime-resolver-generation-tests
  test_main.cpp
  test_rule_edit.cpp
  test_dns_rule_servers.cpp
  test_runtime_resolver_generation_snapshot.cpp
  test_resolver_stream_attempt_owner.cpp
  test_runtime_firewall_lifecycle_resolver_attempt.cpp
  ../src/cache/cache_manager.cpp
  ../src/lists/list_source_decoder.cpp
  ../src/daemon/runtime_resolver_generation_snapshot.cpp
  ../src/daemon/resolver_stream_attempt_owner.cpp
  ../src/daemon/runtime_firewall_lifecycle_resolver_attempt.cpp
  ../src/config/config_writer.cpp
  ../src/dns/keenetic_dns.cpp
  ../src/dns/dns_router.cpp
  ../src/dns/dns_server.cpp
  ../src/dns/dnsmasq_access_policy.cpp
  ../src/dns/dnsmasq_gen.cpp
  ../src/http/http_client.cpp
  ../src/http/http_transport.cpp
  ../src/http/curl_runtime.cpp
  ../src/lists/list_shrink_guard.cpp
  ../src/lists/list_streamer.cpp
  ../src/lists/srs_decoder.cpp
  ../src/config/list_parser.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
)
set_target_properties(
  keen-pbr-runtime-resolver-generation-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-runtime-resolver-generation-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-runtime-resolver-generation-tests PRIVATE
  keen-pbr-doh
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET}
  PkgConfig::ZLIB
  Threads::Threads
)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND
   CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(
    keen-pbr-runtime-resolver-generation-tests PRIVATE stdc++fs)
endif()
target_compile_options(
  keen-pbr-runtime-resolver-generation-tests PRIVATE
  -ffunction-sections
  -fdata-sections
)
target_link_options(
  keen-pbr-runtime-resolver-generation-tests PRIVATE
  -Wl,--gc-sections
)
keen_pbr_apply_project_options(
  keen-pbr-runtime-resolver-generation-tests)
add_test(
  NAME keen-pbr-runtime-resolver-generation-tests
  COMMAND keen-pbr-runtime-resolver-generation-tests
)

# Keep ConfigStore's allocation-free prepared publication seam independently
# buildable. It does not pull daemon lifecycle or API integration into this
# target; those layers consume the exact-handle CAS in a later slice.
add_executable(test_config_store
  test_main.cpp
  test_config_store.cpp
  ../src/config/config.cpp
  ../src/config/list_parser.cpp
  ../src/daemon/config_store.cpp
  ../src/dns/dns_probe_server.cpp
  ../src/dns/dns_server.cpp
  ../src/firewall/port_spec_util.cpp
  ../src/http/curl_runtime.cpp
  ../src/http/http_client.cpp
  ../src/http/http_transport.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_version_resource.cpp
  ../src/keenetic/ndms_version_resource_production.cpp
  ../src/keenetic/ndms_version_projection.cpp
  ../src/keenetic/ndms_version_projection_production.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/util/system_info.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(test_config_store PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(test_config_store PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(test_config_store PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET}
  Threads::Threads
)
target_compile_options(test_config_store PRIVATE
  -ffunction-sections
  -fdata-sections
)
target_link_options(test_config_store PRIVATE
  -Wl,--gc-sections
)
keen_pbr_apply_project_options(test_config_store)
add_test(NAME test_config_store COMMAND test_config_store)

# Exercise per-rule primary/fallback selection together with its real config,
# dependency, routing-state and OpenConnect firewall consumers. Function-level
# collection keeps unused daemon/firewall execution paths out of this target.
add_executable(keen-pbr-route-failure-policy-tests
  test_main.cpp
  test_route_failure_policy.cpp
  test_route_failure_policy_firewall.cpp
  test_config_validation.cpp
  test_config_validation_complete_metadata.cpp
  test_api_config_validation_json.cpp
  test_dns_server.cpp
  test_config_migration_history.cpp
  test_config_backup_migration.cpp
  test_dependency_analysis.cpp
  test_outbound_delete.cpp
  test_routing_state.cpp
  ../src/config/config.cpp
  ../src/config/dependency_analysis.cpp
  ../src/config/outbound_delete.cpp
  ../src/config/list_parser.cpp
  ../src/config/routing_state.cpp
  ../src/dns/dns_probe_server.cpp
  ../src/dns/dns_server.cpp
  ../src/firewall/firewall_runtime.cpp
  ../src/firewall/port_spec_util.cpp
  ../src/http/curl_runtime.cpp
  ../src/http/http_client.cpp
  ../src/http/http_transport.cpp
  ../src/keenetic/internal_vpn_ingress_resolver.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_version_resource.cpp
  ../src/keenetic/ndms_version_resource_production.cpp
  ../src/keenetic/ndms_version_projection.cpp
  ../src/keenetic/ndms_version_projection_production.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/routing/firewall_state.cpp
  ../src/routing/netlink.cpp
  ../src/routing/raw_rtnetlink_codec.cpp
  ../src/routing/policy_rule.cpp
  ../src/routing/route_table.cpp
  ../src/routing/target.cpp
  ../src/util/system_info.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-route-failure-policy-tests PROPERTIES
  CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_compile_definitions(keen-pbr-route-failure-policy-tests PRIVATE
  KEEN_PBR3_TESTING)
if(USE_KEENETIC_API)
  target_compile_definitions(keen-pbr-route-failure-policy-tests PRIVATE USE_KEENETIC_API)
endif()
target_include_directories(keen-pbr-route-failure-policy-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/third_party/doctest
  ${LIBNL_INCLUDE_DIRS} ${LIBNL_ROUTE_INCLUDE_DIRS})
target_link_libraries(keen-pbr-route-failure-policy-tests PRIVATE
  nlohmann_json::nlohmann_json fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET} PkgConfig::LIBNL PkgConfig::LIBNL_ROUTE
  Threads::Threads)
target_compile_options(keen-pbr-route-failure-policy-tests PRIVATE
  -ffunction-sections -fdata-sections)
target_link_options(keen-pbr-route-failure-policy-tests PRIVATE -Wl,--gc-sections)
keen_pbr_apply_project_options(keen-pbr-route-failure-policy-tests)
# The production crash-reporting -rdynamic would retain every exported
# firewall function despite --gc-sections. This focused executable needs only
# its tested consumers, not the complete daemon dependency graph.
target_link_options(keen-pbr-route-failure-policy-tests PRIVATE -Wl,--no-export-dynamic)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-route-failure-policy-tests PRIVATE stdc++fs)
endif()
add_test(NAME keen-pbr-route-failure-policy-tests COMMAND keen-pbr-route-failure-policy-tests)

# Exercise list-source selection, empty-list matches and per-family routing
# together without the daemon/API monolith or a live router. Build every
# required typed consumer from current headers; do not reuse a private archive.
# These cases are already in the main suite. Keep this manually selected
# target out of the default build/CTest so CI does not compile them twice.
add_executable(keen-pbr-routing-list-review-tests EXCLUDE_FROM_ALL
  test_main.cpp
  test_firewall_counter_evidence.cpp
  test_iptables_builder.cpp
  test_nftables_builder.cpp
  test_runtime_state_machine.cpp
  test_test_routing.cpp
  ../src/health/tunnel_probe_report.cpp
  test_firewall_verifier.cpp
  test_firewall_runtime.cpp
  test_list_streamer.cpp
  test_cache_manager_durability.cpp
  test_dnsmasq_gen.cpp
  test_internal_vpn_server_resolver.cpp
  test_nfqws_log_reader.cpp
  test_catalog_setup_planner.cpp
  test_sing_box_transport_pause.cpp
  test_runtime_route_health_plan.cpp
  test_routing_state.cpp
  ../src/cache/cache_manager.cpp
  ../src/lists/list_source_decoder.cpp
  ../src/cmd/test_routing.cpp
  ../src/daemon/config_store.cpp
  ../src/config/config.cpp
  ../src/config/config_writer.cpp
  ../src/config/list_parser.cpp
  ../src/config/routing_state.cpp
  ../src/daemon/runtime_route_health_plan.cpp
  ../src/dns/dns_router.cpp
  ../src/dns/dns_probe_server.cpp
  ../src/dns/dns_server.cpp
  ../src/dns/dnsmasq_access_policy.cpp
  ../src/dns/dnsmasq_gen.cpp
  ../src/dns/keenetic_dns.cpp
  ../src/firewall/firewall.cpp
  ../src/firewall/firewall_runtime.cpp
  ../src/firewall/iptables.cpp
  ../src/firewall/ipset_restore_pipe.cpp
  ../src/firewall/nftables.cpp
  ../src/firewall/nft_batch_pipe.cpp
  ../src/firewall/firewall_verifier.cpp
  ../src/firewall/rule_counter_evidence.cpp
  ../src/firewall/iptables_verifier.cpp
  ../src/firewall/nftables_verifier.cpp
  ../src/firewall/port_spec_util.cpp
  ../src/firewall/ppe_deoffload.cpp
  ../src/firewall/ttl_bypass.cpp
  ../src/http/curl_runtime.cpp
  ../src/health/routing_health_checker.cpp
  ../src/http/http_client.cpp
  ../src/http/http_transport.cpp
  ../src/keenetic/internal_vpn_ingress_resolver.cpp
  ../src/keenetic/internal_vpn_server_resolver.cpp
  ../src/keenetic/ndms_interface_inventory.cpp
  ../src/keenetic/ndms_wireguard_identity.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_version_resource.cpp
  ../src/keenetic/ndms_version_resource_production.cpp
  ../src/keenetic/ndms_version_projection.cpp
  ../src/keenetic/ndms_version_projection_production.cpp
  ../src/lists/list_set_usage.cpp
  ../src/lists/ipset.cpp
  ../src/lists/kernel_set_tester.cpp
  ../src/lists/list_shrink_guard.cpp
  ../src/lists/list_streamer.cpp
  ../src/lists/srs_decoder.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/routing/firewall_state.cpp
  ../src/routing/interface_monitor.cpp
  ../src/routing/netlink.cpp
  ../src/routing/raw_rtnetlink_codec.cpp
  ../src/routing/policy_rule.cpp
  ../src/routing/route_table.cpp
  ../src/routing/routing_verifier.cpp
  ../src/routing/target.cpp
  ../src/runtime/nfqws_runtime_contract.cpp
  ../src/runtime/runtime_state_machine.cpp
  ../src/setup/catalog_setup_planner.cpp
  ../src/update/sing_box_transport_pause.cpp
  ../src/util/firewall_backend_utils.cpp
  ../src/util/blocking_executor.cpp
  ../src/util/ipv6_support.cpp
  ../src/util/last_command_failure.cpp
  ../src/util/network_routes.cpp
  ../src/util/nfqws_validator.cpp
  ../src/util/system_info.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-routing-list-review-tests PROPERTIES
  CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_compile_definitions(keen-pbr-routing-list-review-tests PRIVATE
  KEEN_PBR3_TESTING USE_KEENETIC_API)
if(WITH_API)
  target_compile_definitions(keen-pbr-routing-list-review-tests PRIVATE WITH_API)
  target_sources(keen-pbr-routing-list-review-tests PRIVATE
    test_runtime_outbound_state.cpp ../src/health/runtime_outbound_state.cpp
    ../src/health/circuit_breaker.cpp)
endif()
target_include_directories(keen-pbr-routing-list-review-tests PRIVATE
  $<TARGET_PROPERTY:keen-pbr,INCLUDE_DIRECTORIES>
  ${KEEN_PBR_GENERATED_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/third_party/doctest
  ${LIBNL_INCLUDE_DIRS} ${LIBNL_ROUTE_INCLUDE_DIRS})
target_link_libraries(keen-pbr-routing-list-review-tests PRIVATE
  keen-pbr-doh nlohmann_json::nlohmann_json fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET} PkgConfig::ZLIB PkgConfig::LIBNL
  PkgConfig::LIBNL_ROUTE Threads::Threads ${LIBRESOLV})
target_compile_options(keen-pbr-routing-list-review-tests PRIVATE
  -ffunction-sections -fdata-sections)
keen_pbr_apply_project_options(keen-pbr-routing-list-review-tests)
target_link_options(keen-pbr-routing-list-review-tests PRIVATE
  -Wl,--gc-sections -Wl,--no-export-dynamic)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-routing-list-review-tests PRIVATE stdc++fs)
endif()

# Keep the Unix control ingress owner independently runnable. Business
# dispatch remains in Daemon; this target proves framing, peer transfer,
# bounded rejection and stop/join/unlink without linking the backend.
add_executable(keen-pbr-ipc-control-service-tests
  test_main.cpp
  test_control_protocol.cpp
  test_ipc_control_service.cpp
  ../src/ipc/ipc_control_service.cpp
  ../src/ipc/control_protocol.cpp
  ../src/ipc/control_client.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-ipc-control-service-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(keen-pbr-ipc-control-service-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_compile_definitions(keen-pbr-ipc-control-service-tests PRIVATE
  KEEN_PBR3_TESTING
)
target_link_libraries(keen-pbr-ipc-control-service-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  Threads::Threads
)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND
   CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(
    keen-pbr-ipc-control-service-tests PRIVATE stdc++fs)
endif()
target_compile_options(keen-pbr-ipc-control-service-tests PRIVATE
  -ffunction-sections
  -fdata-sections
)
target_link_options(keen-pbr-ipc-control-service-tests PRIVATE
  -Wl,--gc-sections
)
keen_pbr_apply_project_options(keen-pbr-ipc-control-service-tests)
add_test(
  NAME keen-pbr-ipc-control-service-tests
  COMMAND keen-pbr-ipc-control-service-tests
)

# Keep UrltestManager's worker/generation/lifetime contract independently
# runnable. A daemon-header edit must not force the monolithic backend suite
# to relink merely to prove that an old probe cannot observe a new marks
# generation.
add_executable(keen-pbr-urltest-manager-tests
  test_main.cpp
  test_urltest_manager.cpp
  ../src/health/circuit_breaker.cpp
  ../src/health/url_tester.cpp
  ../src/http/http_transport.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/routing/urltest_manager.cpp
  ../src/util/blocking_executor.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-urltest-manager-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(keen-pbr-urltest-manager-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_compile_definitions(keen-pbr-urltest-manager-tests PRIVATE
  KEEN_PBR3_TESTING
)
target_link_libraries(keen-pbr-urltest-manager-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET}
  Threads::Threads
)
target_compile_options(keen-pbr-urltest-manager-tests PRIVATE
  -ffunction-sections
  -fdata-sections
)
target_link_options(keen-pbr-urltest-manager-tests PRIVATE
  -Wl,--gc-sections
)
keen_pbr_apply_project_options(keen-pbr-urltest-manager-tests)
add_test(
  NAME keen-pbr-urltest-manager-tests
  COMMAND keen-pbr-urltest-manager-tests
)

# Probe queue saturation and real freshness/publication without a router.
add_executable(keen-pbr-interface-probe-tests
  test_main.cpp
  test_interface_probe.cpp
  test_interface_probe_execution.cpp
  test_targeted_probe_admission.cpp
  ../src/health/interface_probe.cpp
  ../src/health/runtime_outbound_state.cpp
  ../src/health/url_tester.cpp
  ../src/http/http_transport.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/util/blocking_executor.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-interface-probe-tests PROPERTIES
  CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(keen-pbr-interface-probe-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest)
target_compile_definitions(keen-pbr-interface-probe-tests PRIVATE KEEN_PBR3_TESTING)
if(WITH_API)
  target_compile_definitions(keen-pbr-interface-probe-tests PRIVATE WITH_API)
endif()
target_link_libraries(keen-pbr-interface-probe-tests PRIVATE
  nlohmann_json::nlohmann_json fmt::fmt-header-only
  ${KEEN_PBR_CURL_TARGET} PkgConfig::LIBNL PkgConfig::LIBNL_ROUTE Threads::Threads)
target_compile_options(keen-pbr-interface-probe-tests PRIVATE -ffunction-sections -fdata-sections)
# Do not let the production -rdynamic retain unused full runtime/netlink
# builders; this executable uses their pure probe-evidence classification.
target_link_options(keen-pbr-interface-probe-tests PRIVATE
  -Wl,--gc-sections -Wl,--no-export-dynamic)
keen_pbr_apply_project_options(keen-pbr-interface-probe-tests)
add_test(NAME keen-pbr-interface-probe-tests COMMAND keen-pbr-interface-probe-tests)

# Keep the allocation-free runtime firewall core publication checkpoint
# independently buildable. No Daemon, backend, Netlink or scheduler belongs
# in this target.
add_executable(keen-pbr-runtime-firewall-publication-tests
  test_main.cpp
  test_runtime_firewall_core_publication.cpp
  test_runtime_firewall_conntrack_tail_plan.cpp
  test_runtime_firewall_meta_tail_plan.cpp
  test_runtime_firewall_publication_tail_progress.cpp
  test_runtime_firewall_resolver_tail_plan.cpp
  test_runtime_firewall_tail_effect_dispatch.cpp
  test_runtime_firewall_terminal_tail_plan.cpp
  test_runtime_resolver_publication.cpp
  ../src/daemon/runtime_firewall_core_publication.cpp
  ../src/daemon/runtime_firewall_conntrack_tail_plan.cpp
  ../src/daemon/runtime_firewall_meta_tail_plan.cpp
  ../src/daemon/runtime_firewall_resolver_tail_plan.cpp
  ../src/daemon/runtime_firewall_terminal_tail_plan.cpp
  ../src/daemon/runtime_resolver_publication.cpp
  ../src/daemon/resolver_sync_state_machine.cpp
  ../src/routing/firewall_state.cpp
)
set_target_properties(
  keen-pbr-runtime-firewall-publication-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-runtime-firewall-publication-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-runtime-firewall-publication-tests PRIVATE
  nlohmann_json::nlohmann_json
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-runtime-firewall-publication-tests)
add_test(
  NAME keen-pbr-runtime-firewall-publication-tests
  COMMAND keen-pbr-runtime-firewall-publication-tests
)

# Keep native-VPN active/LKG ownership and pure snapshot interpretation
# independently buildable. This owner has no Daemon, backend, NDMS transport,
# admission or recovery dependency.
add_executable(keen-pbr-internal-vpn-resolution-cache-tests
  test_main.cpp
  test_internal_vpn_resolution_cache.cpp
  test_runtime_internal_vpn_lkg_store.cpp
  test_runtime_cold_boot_publication.cpp
  ../src/dns/dnsmasq_access_policy.cpp
  ../src/daemon/internal_vpn_resolution_cache.cpp
  ../src/daemon/runtime_cold_boot_publication.cpp
  ../src/daemon/runtime_firewall_core_publication.cpp
  ../src/daemon/runtime_resolver_publication.cpp
  ../src/daemon/resolver_sync_state_machine.cpp
  ../src/daemon/runtime_internal_vpn_lkg_store.cpp
  ../src/keenetic/internal_vpn_ingress_resolver.cpp
  ../src/keenetic/internal_vpn_server_resolver.cpp
  ../src/keenetic/internal_vpn_service_resolver.cpp
  ../src/keenetic/ndms_interface_inventory.cpp
  ../src/keenetic/ndms_wireguard_identity.cpp
  ../src/util/traced_mutex.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/routing/firewall_state.cpp
)
set_target_properties(
  keen-pbr-internal-vpn-resolution-cache-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-internal-vpn-resolution-cache-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-internal-vpn-resolution-cache-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  Threads::Threads
)
target_compile_options(
  keen-pbr-internal-vpn-resolution-cache-tests PRIVATE
  -ffunction-sections
  -fdata-sections
)
target_link_options(
  keen-pbr-internal-vpn-resolution-cache-tests PRIVATE
  -Wl,--gc-sections
)
keen_pbr_apply_project_options(
  keen-pbr-internal-vpn-resolution-cache-tests)
add_test(
  NAME keen-pbr-internal-vpn-resolution-cache-tests
  COMMAND keen-pbr-internal-vpn-resolution-cache-tests
)

# Keep the lifecycle completion bridge independently buildable. It is the
# allocation-safe hand-off between asynchronous firewall publication and a
# non-control lifecycle caller; no daemon integration belongs in this target.
add_executable(keen-pbr-runtime-firewall-lifecycle-completion-tests
  test_main.cpp
  test_runtime_firewall_lifecycle_completion.cpp
  ../src/daemon/runtime_firewall_lifecycle_completion.cpp
)
set_target_properties(
  keen-pbr-runtime-firewall-lifecycle-completion-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-runtime-firewall-lifecycle-completion-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-runtime-firewall-lifecycle-completion-tests PRIVATE
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-runtime-firewall-lifecycle-completion-tests)
add_test(
  NAME keen-pbr-runtime-firewall-lifecycle-completion-tests
  COMMAND keen-pbr-runtime-firewall-lifecycle-completion-tests
)

# Keep cold-boot terminal planning independently buildable. The policy is a
# production-header seam: no Daemon, API, netlink or firewall backend belongs
# in this target.
add_executable(keen-pbr-runtime-cold-boot-terminal-policy-tests
  test_main.cpp
  test_runtime_cold_boot_terminal_policy.cpp
  ../src/daemon/runtime_firewall_lifecycle_completion.cpp
)
set_target_properties(
  keen-pbr-runtime-cold-boot-terminal-policy-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-runtime-cold-boot-terminal-policy-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-runtime-cold-boot-terminal-policy-tests PRIVATE
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-runtime-cold-boot-terminal-policy-tests)
add_test(
  NAME keen-pbr-runtime-cold-boot-terminal-policy-tests
  COMMAND keen-pbr-runtime-cold-boot-terminal-policy-tests
)

# Keep API retry/destruction ordering independently buildable. This target
# exercises the production header seam without starting HTTP, epoll or netlink.
add_executable(keen-pbr-api-runtime-lifecycle-tests
  test_main.cpp
  test_api_runtime_lifecycle.cpp
)
set_target_properties(
  keen-pbr-api-runtime-lifecycle-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-api-runtime-lifecycle-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-api-runtime-lifecycle-tests PRIVATE
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-api-runtime-lifecycle-tests)
add_test(
  NAME keen-pbr-api-runtime-lifecycle-tests
  COMMAND keen-pbr-api-runtime-lifecycle-tests
)

# Check additive API response metadata without rebuilding the daemon/API
# monolith after every generated schema change.
if(WITH_API)
  add_executable(keen-pbr-api-operation-errors-tests
    test_main.cpp
    test_api_operation_errors.cpp
    test_api_config_validation_json.cpp
    test_nfqws_validator.cpp
    test_api_health_routing.cpp
    test_list_refresh_request.cpp
    ../src/api/handler_health_routing.cpp
    ../src/api/handler_lists_refresh.cpp
    ../src/health/routing_health_checker.cpp
    ../src/firewall/ppe_deoffload.cpp
    ../src/util/nfqws_validator.cpp
  )
  set_target_properties(keen-pbr-api-operation-errors-tests PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
  target_compile_definitions(keen-pbr-api-operation-errors-tests PRIVATE WITH_API)
  target_include_directories(keen-pbr-api-operation-errors-tests PRIVATE
    ${KEEN_PBR_GENERATED_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/third_party/doctest
    ${LIBNL_INCLUDE_DIRS}
    ${LIBNL_ROUTE_INCLUDE_DIRS}
  )
  target_link_libraries(keen-pbr-api-operation-errors-tests PRIVATE
    nlohmann_json::nlohmann_json fmt::fmt-header-only Threads::Threads)
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
    target_link_libraries(keen-pbr-api-operation-errors-tests PRIVATE stdc++fs)
  endif()
  target_compile_options(keen-pbr-api-operation-errors-tests PRIVATE
    -ffunction-sections -fdata-sections)
  keen_pbr_apply_project_options(keen-pbr-api-operation-errors-tests)
  # Exercise the production parser without retaining server registration and
  # its unrelated API/daemon dependencies in this focused executable.
  target_link_options(keen-pbr-api-operation-errors-tests PRIVATE
    -Wl,--gc-sections -Wl,--no-export-dynamic)
  add_test(NAME keen-pbr-api-operation-errors-tests
    COMMAND keen-pbr-api-operation-errors-tests)

  # Notification preferences have no daemon/runtime mutation dependency. Keep
  # their bounded persistence and HTTP/SSE handler behavior in a focused gate.
  add_executable(keen-pbr-notifications-tests
    test_main.cpp
    test_notification_state.cpp
    test_api_notifications.cpp
    test_service_process_restart.cpp
    ../src/log/notification_state.cpp
    ../src/config/config_writer.cpp
    ../src/api/handler_logs.cpp
    ../src/api/handler_reload.cpp
    ../src/api/status_stream.cpp
    ../src/api/sse_broadcaster.cpp
    ../src/log/file_sink.cpp
    ../src/log/logger.cpp
    ../src/log/trace.cpp
    ../src/util/last_command_failure.cpp
    ../src/util/traced_mutex.cpp
  )
  set_target_properties(keen-pbr-notifications-tests PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
  target_compile_definitions(keen-pbr-notifications-tests PRIVATE
    WITH_API KEEN_PBR3_TESTING)
  target_include_directories(keen-pbr-notifications-tests PRIVATE
    ${KEEN_PBR_GENERATED_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/third_party/doctest
    ${LIBNL_INCLUDE_DIRS}
    ${LIBNL_ROUTE_INCLUDE_DIRS}
  )
  target_link_libraries(keen-pbr-notifications-tests PRIVATE
    nlohmann_json::nlohmann_json fmt::fmt-header-only
    httplib::httplib Threads::Threads)
  if(HTTPLIB_ANL_LIB)
    target_link_libraries(keen-pbr-notifications-tests PRIVATE ${HTTPLIB_ANL_LIB})
  endif()
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
    target_link_libraries(keen-pbr-notifications-tests PRIVATE stdc++fs)
  endif()
  target_compile_options(keen-pbr-notifications-tests PRIVATE
    -ffunction-sections -fdata-sections)
  keen_pbr_apply_project_options(keen-pbr-notifications-tests)
  target_link_options(keen-pbr-notifications-tests PRIVATE
    -Wl,--gc-sections -Wl,--no-export-dynamic)
  add_test(NAME keen-pbr-notifications-tests COMMAND keen-pbr-notifications-tests)

  # Router log retention and subscription refresh without a full daemon link.
  add_executable(keen-pbr-log-retention-tests
    test_main.cpp test_log_size_bounds.cpp
    ../src/log/file_sink.cpp ../src/log/nfqws_log_maintenance.cpp
    ../src/health/nfqws_scan_source.cpp)
  add_executable(keen-pbr-subscription-refresh-tests
    test_main.cpp test_subscription_refresh.cpp test_subscription_store.cpp
    test_subscription_import_plan.cpp test_subscription_notices.cpp
    test_subscription_transport_update.cpp
    ../src/config/subscription_refresh.cpp ../src/config/subscription_store.cpp
    ../src/config/subscription_import_plan.cpp ../src/config/subscription_fetch_policy.cpp
    ../src/config/config_writer.cpp ../src/util/base64.cpp
    ../src/api/subscription_transport_update.cpp)
  # Exercise private subscription archives, file rollback and offline recovery
  # directly through their production helpers, without HTTP server or daemon.
  add_executable(keen-pbr-subscription-backup-tests
    test_main.cpp test_subscription_backup.cpp test_backup_subscriptions.cpp
    test_config_validation.cpp test_config_migration_history.cpp
    test_config_passthrough.cpp
    test_config_backup_migration.cpp
    test_outbound_delete.cpp
    ../src/config/outbound_delete.cpp ../src/config/dependency_analysis.cpp
    ../src/config/routing_state.cpp
    test_persistent_snapshot.cpp test_recovery_coordinator.cpp
    ../src/config/subscription_backup.cpp ../src/config/subscription_refresh.cpp
    ../src/config/subscription_store.cpp ../src/config/subscription_import_plan.cpp
    ../src/config/subscription_fetch_policy.cpp ../src/config/config.cpp
    ../src/config/config_writer.cpp ../src/util/base64.cpp
    ../src/config/list_parser.cpp ../src/firewall/port_spec_util.cpp
    ../src/dns/dns_server.cpp ../src/dns/dns_probe_server.cpp
    ../src/util/system_info.cpp
    ../src/keenetic/ndms_rci_json_resource.cpp
    ../src/keenetic/ndms_version_resource.cpp
    ../src/keenetic/ndms_version_resource_production.cpp
    ../src/keenetic/ndms_version_projection.cpp
    ../src/keenetic/ndms_version_projection_production.cpp
    ../src/http/curl_runtime.cpp ../src/http/http_client.cpp ../src/http/http_transport.cpp
    ../src/backup/persistent_snapshot.cpp ../src/backup/recovery_coordinator.cpp
    ../src/backup/restore_journal.cpp
    ../src/api/handler_backup.cpp ../src/api/sse_broadcaster.cpp)
  target_include_directories(keen-pbr-subscription-backup-tests PRIVATE
    ${LIBNL_INCLUDE_DIRS} ${LIBNL_ROUTE_INCLUDE_DIRS})
  # Config validation cases, like the main suite, exercise Keenetic's DNS
  # provider with mocked version discovery; use its production compile branch.
  target_compile_definitions(keen-pbr-subscription-backup-tests PRIVATE USE_KEENETIC_API)
  target_link_libraries(keen-pbr-subscription-backup-tests PRIVATE ${KEEN_PBR_CURL_TARGET})
  foreach(slice_target keen-pbr-log-retention-tests keen-pbr-subscription-refresh-tests
                       keen-pbr-subscription-backup-tests)
    target_sources(${slice_target} PRIVATE
      ../src/log/logger.cpp ../src/log/trace.cpp
      ../src/util/last_command_failure.cpp ../src/util/traced_mutex.cpp)
    set_target_properties(${slice_target} PROPERTIES
      CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
    target_compile_definitions(${slice_target} PRIVATE WITH_API KEEN_PBR3_TESTING)
    target_include_directories(${slice_target} PRIVATE
      ${KEEN_PBR_GENERATED_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include
      ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/third_party/doctest)
    target_link_libraries(${slice_target} PRIVATE nlohmann_json::nlohmann_json
      fmt::fmt-header-only httplib::httplib Threads::Threads)
    if(HTTPLIB_ANL_LIB)
      target_link_libraries(${slice_target} PRIVATE ${HTTPLIB_ANL_LIB})
    endif()
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
      target_link_libraries(${slice_target} PRIVATE stdc++fs)
    endif()
    target_compile_options(${slice_target} PRIVATE -ffunction-sections -fdata-sections)
    keen_pbr_apply_project_options(${slice_target})
    target_link_options(${slice_target} PRIVATE -Wl,--gc-sections -Wl,--no-export-dynamic)
    add_test(NAME ${slice_target} COMMAND ${slice_target})
  endforeach()

  # Exercise connection/routing evidence and its opt-in HTTP transport without
  # linking unrelated API registration, NDMS or the daemon. No external network
  # is required: the transfer regressions below use an in-process loopback server.
  add_executable(keen-pbr-connections-history-tests
    test_main.cpp
    test_routing_http_probe.cpp
    test_http_client.cpp
    ../src/health/routing_http_probe.cpp
    ../src/config/list_parser.cpp
    ../src/health/url_tester.cpp
    ../src/http/http_client.cpp
    ../src/http/http_transport.cpp
    ../src/http/curl_runtime.cpp
    test_routing_firewall_evidence_view.cpp
    ../src/log/logger.cpp
    ../src/log/trace.cpp
    test_routing_policy_evidence_view.cpp
    ../src/routing/policy_rule_evidence.cpp
    test_connection_history.cpp
    test_connection_query.cpp
    ../src/api/handler_connections.cpp
    ../src/api/connection_query.cpp
  )
  set_target_properties(keen-pbr-connections-history-tests PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
  target_compile_definitions(keen-pbr-connections-history-tests PRIVATE
    WITH_API KEEN_PBR3_TESTING)
  target_include_directories(keen-pbr-connections-history-tests PRIVATE
    ${KEEN_PBR_GENERATED_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/third_party/doctest
    ${LIBNL_INCLUDE_DIRS}
    ${LIBNL_ROUTE_INCLUDE_DIRS}
  )
  target_link_libraries(keen-pbr-connections-history-tests PRIVATE
    nlohmann_json::nlohmann_json fmt::fmt-header-only
    httplib::httplib Threads::Threads ${KEEN_PBR_CURL_TARGET} PkgConfig::ZLIB)
  if(HTTPLIB_ANL_LIB)
    target_link_libraries(keen-pbr-connections-history-tests PRIVATE ${HTTPLIB_ANL_LIB})
  endif()
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
    target_link_libraries(keen-pbr-connections-history-tests PRIVATE stdc++fs)
  endif()
  target_compile_options(keen-pbr-connections-history-tests PRIVATE
    -ffunction-sections -fdata-sections)
  keen_pbr_apply_project_options(keen-pbr-connections-history-tests)
  target_link_options(keen-pbr-connections-history-tests PRIVATE
    -Wl,--gc-sections -Wl,--no-export-dynamic)
  add_test(NAME keen-pbr-connections-history-tests COMMAND
    keen-pbr-connections-history-tests)

  # Manual focused aggregate: each test is also in the normal keen-pbr-tests
  # gate. Keep list pagination and the shared connection case-fold contract
  # testable without relinking the daemon and unrelated mutation handlers.
  add_executable(keen-pbr-list-query-tests EXCLUDE_FROM_ALL
    test_main.cpp
    test_list_query.cpp
    test_connection_query.cpp
    test_list_preview.cpp
    test_route_rule_retirement.cpp
    test_srs_decoder.cpp
    test_catalog_setup_planner.cpp
    test_list_source_decoder.cpp
    test_api_list_preview.cpp
    ../src/api/handler_lists_query.cpp
    ../src/api/handler_list_preview.cpp
    ../src/api/connection_query.cpp
    ../src/api/sse_broadcaster.cpp
    ../src/lists/list_preview.cpp
    ../src/lists/srs_decoder.cpp
    ../src/lists/list_source_decoder.cpp
    ../src/config/list_parser.cpp
    ../src/config/config.cpp
    ../src/setup/catalog_setup_planner.cpp
    ../src/dns/dns_probe_server.cpp
    ../src/dns/dns_server.cpp
    ../src/firewall/port_spec_util.cpp
    ../src/keenetic/ndms_rci_json_resource.cpp
    ../src/keenetic/ndms_version_resource.cpp
    ../src/keenetic/ndms_version_resource_production.cpp
    ../src/keenetic/ndms_version_projection.cpp
    ../src/keenetic/ndms_version_projection_production.cpp
    ../src/util/system_info.cpp
    ../src/http/http_client.cpp
    ../src/http/http_transport.cpp
    ../src/http/curl_runtime.cpp
    ../src/log/logger.cpp
    ../src/log/trace.cpp
    ../src/util/traced_mutex.cpp
  )
  set_target_properties(keen-pbr-list-query-tests PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
  target_compile_definitions(keen-pbr-list-query-tests PRIVATE
    WITH_API KEEN_PBR3_TESTING)
  target_include_directories(keen-pbr-list-query-tests PRIVATE
    ${KEEN_PBR_GENERATED_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/third_party/doctest
    ${LIBNL_INCLUDE_DIRS}
    ${LIBNL_ROUTE_INCLUDE_DIRS}
  )
  target_link_libraries(keen-pbr-list-query-tests PRIVATE
    nlohmann_json::nlohmann_json fmt::fmt-header-only
    httplib::httplib Threads::Threads ${KEEN_PBR_CURL_TARGET} PkgConfig::ZLIB)
  if(HTTPLIB_ANL_LIB)
    target_link_libraries(keen-pbr-list-query-tests PRIVATE ${HTTPLIB_ANL_LIB})
  endif()
  if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
    target_link_libraries(keen-pbr-list-query-tests PRIVATE stdc++fs)
  endif()
  target_compile_options(keen-pbr-list-query-tests PRIVATE
    -ffunction-sections -fdata-sections)
  keen_pbr_apply_project_options(keen-pbr-list-query-tests)
  target_link_options(keen-pbr-list-query-tests PRIVATE
    -Wl,--gc-sections -Wl,--no-export-dynamic)
endif()

# Keep automatic-list rechecks independently testable without the daemon or
# firewall binaries. Includes the real store, scan/task and API view contract.
add_executable(keen-pbr-tunnel-probe-review-tests
  test_main.cpp
  test_entry_review.cpp
  test_tunnel_probe_review.cpp
  test_tunnel_probe_review_view.cpp
  test_tunnel_probe_task.cpp
  test_tunnel_candidate_scan.cpp
  ../src/health/entry_review.cpp
  ../src/health/tunnel_probe_review.cpp
  ../src/health/tunnel_probe_report.cpp
  ../src/health/tunnel_probe_task.cpp
  ../src/health/probe_ip.cpp
  ../src/health/probe_registry.cpp
  ../src/health/tunnel_probe_automation.cpp
  ../src/health/tunnel_candidate_scan.cpp
  ../src/health/probe_candidates.cpp
  ../src/health/host_coverage.cpp
  ../src/health/log_follower.cpp
  ../src/health/nfqws_scan_source.cpp
  ../src/health/differential_probe.cpp
  ../src/config/config_writer.cpp
  ../src/config/list_parser.cpp
  ../src/nfqws/list_match.cpp
  ../src/routing/firewall_state.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
)
set_target_properties(keen-pbr-tunnel-probe-review-tests PROPERTIES
  CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS NO)
target_include_directories(keen-pbr-tunnel-probe-review-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR} ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/third_party/doctest)
target_link_libraries(keen-pbr-tunnel-probe-review-tests PRIVATE
  nlohmann_json::nlohmann_json fmt::fmt-header-only Threads::Threads ${KEEN_PBR_CURL_TARGET})
keen_pbr_apply_project_options(keen-pbr-tunnel-probe-review-tests)
foreach(target keen-pbr-tunnel-probe-review-tests keen-pbr-tests)
  keen_pbr_add_probe_ip_registry(${target})
  if(TARGET PkgConfig::PROBE_CRYPTO)
    target_sources(${target} PRIVATE test_probe_ip_registry.cpp)
  endif()
endforeach()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-tunnel-probe-review-tests PRIVATE stdc++fs)
endif()
add_test(NAME keen-pbr-tunnel-probe-review-tests COMMAND keen-pbr-tunnel-probe-review-tests)
if(TARGET PkgConfig::PROBE_CRYPTO)
  target_sources(keen-pbr-tunnel-probe-review-tests PRIVATE ../src/log/notification_state.cpp)
  add_test(NAME keen-pbr-probe-ip-handoff COMMAND ${Python3_EXECUTABLE} -B
    ${CMAKE_CURRENT_SOURCE_DIR}/run_probe_ip_fixture.py $<TARGET_FILE:keen-pbr-tunnel-probe-review-tests>)
endif()

# Keep tmpfs DNS observation log maintenance independently buildable. This
# target verifies the same-inode truncate contract used with dnsmasq's live
# O_APPEND descriptor without linking the daemon/API monolith.
add_executable(keen-pbr-dns-query-log-maintenance-tests
  test_main.cpp
  test_dns_query_log_maintenance.cpp
  ../src/dns/dns_query_log_maintenance.cpp
)
set_target_properties(
  keen-pbr-dns-query-log-maintenance-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-dns-query-log-maintenance-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-dns-query-log-maintenance-tests PRIVATE
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-dns-query-log-maintenance-tests)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(
    keen-pbr-dns-query-log-maintenance-tests PRIVATE stdc++fs)
endif()
add_test(
  NAME keen-pbr-dns-query-log-maintenance-tests
  COMMAND keen-pbr-dns-query-log-maintenance-tests
)

# Keep the delayed runtime-firewall transport owner independently buildable.
# Domain publication remains covered by the daemon suite; this target fixes
# the owner-specific scheduler, watchdog, coalescing and shutdown seams.
add_executable(keen-pbr-runtime-firewall-owner-tests
  test_main.cpp
  test_runtime_firewall_generation_input.cpp
  test_runtime_firewall_immediate_completion.cpp
  test_runtime_firewall_operation_owner.cpp
  test_runtime_firewall_terminal_owner.cpp
  test_runtime_firewall_worker_operation.cpp
  test_runtime_stop_cleanup_transaction.cpp
  ../src/daemon/runtime_firewall_operation_owner.cpp
  ../src/daemon/runtime_firewall_immediate_completion.cpp
  ../src/daemon/runtime_firewall_lifecycle_completion.cpp
  ../src/daemon/runtime_firewall_generation_input.cpp
  ../src/runtime/periodic_task_metrics.cpp
  ../src/util/blocking_executor.cpp
  ../src/util/traced_mutex.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
)
set_target_properties(keen-pbr-runtime-firewall-owner-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(keen-pbr-runtime-firewall-owner-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(keen-pbr-runtime-firewall-owner-tests PRIVATE
  nlohmann_json::nlohmann_json
  fmt::fmt-header-only
  Threads::Threads
)
keen_pbr_apply_project_options(keen-pbr-runtime-firewall-owner-tests)
add_test(
  NAME keen-pbr-runtime-firewall-owner-tests
  COMMAND keen-pbr-runtime-firewall-owner-tests
)

# Keep strict STOP absence classification independently buildable. The
# production backend/link gate still exercises the command and inventory
# plumbing; this focused target locks the fail-closed pure classifier.
add_executable(keen-pbr-firewall-cleanup-absence-tests
  test_main.cpp
  test_firewall_cleanup_absence.cpp
)
set_target_properties(
  keen-pbr-firewall-cleanup-absence-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(
  keen-pbr-firewall-cleanup-absence-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
target_link_libraries(
  keen-pbr-firewall-cleanup-absence-tests PRIVATE
  Threads::Threads
)
keen_pbr_apply_project_options(
  keen-pbr-firewall-cleanup-absence-tests)
add_test(
  NAME keen-pbr-firewall-cleanup-absence-tests
  COMMAND keen-pbr-firewall-cleanup-absence-tests
)

add_test(
  NAME keen-pbr-dnsmasq-attempt-receipt-debian-test
  COMMAND /bin/sh
          ${CMAKE_CURRENT_SOURCE_DIR}/test_dnsmasq_attempt_receipt.sh
          ${CMAKE_SOURCE_DIR}/packages/debian/files/usr/lib/keen-pbr/dnsmasq.sh
)
add_test(
  NAME keen-pbr-dnsmasq-attempt-receipt-keenetic-test
  COMMAND /bin/sh
          ${CMAKE_CURRENT_SOURCE_DIR}/test_dnsmasq_attempt_receipt.sh
          ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh
)
add_test(
  NAME keen-pbr-dnsmasq-attempt-receipt-openwrt-test
  COMMAND /bin/sh
          ${CMAKE_CURRENT_SOURCE_DIR}/test_dnsmasq_attempt_receipt.sh
          ${CMAKE_SOURCE_DIR}/packages/openwrt/keen-pbr/files/usr/lib/keen-pbr/dnsmasq.sh
)

# Keep the restore journal independently buildable. It deliberately has no
# API, lifecycle, or startup dependencies, so crash-boundary tests remain
# runnable while handler and startup integration is still under development.
add_executable(keen-pbr-backup-restore-journal-tests
  test_main.cpp
  test_backup_restore_journal.cpp
  test_restore_transaction.cpp
  ../src/backup/restore_journal.cpp
  ../src/backup/restore_transaction.cpp
  ../src/config/config_writer.cpp
)
set_target_properties(keen-pbr-backup-restore-journal-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_compile_definitions(
  keen-pbr-backup-restore-journal-tests PRIVATE KEEN_PBR3_TESTING
)
target_include_directories(keen-pbr-backup-restore-journal-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
  ${CMAKE_SOURCE_DIR}/third_party/nlohmann_json/include
)
target_link_libraries(
  keen-pbr-backup-restore-journal-tests PRIVATE
  nlohmann_json::nlohmann_json
)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(
    keen-pbr-backup-restore-journal-tests PRIVATE stdc++fs
  )
endif()
add_test(
  NAME keen-pbr-backup-restore-journal-tests
  COMMAND keen-pbr-backup-restore-journal-tests
)

# Keep the C++ protocol-3 guardian client independently buildable. Handler and
# startup integration intentionally depend on this target only after its
# process-lifetime and CAS boundaries are proven in isolation.
add_executable(keen-pbr-maintenance-lock-tests
  test_main.cpp
  test_maintenance_lock.cpp
  ../src/update/maintenance_lock.cpp
)
set_target_properties(keen-pbr-maintenance-lock-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_compile_definitions(keen-pbr-maintenance-lock-tests PRIVATE
  KEEN_PBR3_TESTING
  KEEN_PBR_UPDATE_LOCK_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/update-lock.sh"
  KEEN_PBR_PORTABLE_STAT_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/portable-stat.sh"
)
target_include_directories(keen-pbr-maintenance-lock-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
add_test(
  NAME keen-pbr-maintenance-lock-tests
  COMMAND keen-pbr-maintenance-lock-tests
)

# Keep the shell wire protocol independently testable. These tests exercise
# publication races and hostile on-disk metadata without any daemon linkage.
add_executable(keen-pbr-update-lock-protocol-tests
  test_main.cpp
  test_update_lock_protocol.cpp
)
set_target_properties(keen-pbr-update-lock-protocol-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_compile_definitions(keen-pbr-update-lock-protocol-tests PRIVATE
  KEEN_PBR_UPDATE_LOCK_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/update-lock.sh"
  KEEN_PBR_PORTABLE_STAT_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/portable-stat.sh"
)
target_include_directories(keen-pbr-update-lock-protocol-tests PRIVATE
  ${CMAKE_SOURCE_DIR}/third_party/doctest
)
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-update-lock-protocol-tests PRIVATE stdc++fs)
endif()
add_test(
  NAME keen-pbr-update-lock-protocol-tests
  COMMAND keen-pbr-update-lock-protocol-tests
)

add_test(
  NAME keen-pbr-dnsmasq-helper-lkg
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-dnsmasq-helper-lkg.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh
    ${CMAKE_SOURCE_DIR}/packages/openwrt/keen-pbr/files/usr/lib/keen-pbr/dnsmasq.sh
    ${CMAKE_SOURCE_DIR}/packages/debian/files/usr/lib/keen-pbr/dnsmasq.sh
)

add_test(
  NAME keen-pbr-dnsmasq-helper-timing
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-dnsmasq-helper-timing.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh
)

add_test(
  NAME keen-pbr-dnsmasq-direct-fallback
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-dnsmasq-direct-fallback.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh
)

add_test(
  NAME keen-pbr-installer-dns-rollback
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-installer-dns-rollback.sh
    ${CMAKE_SOURCE_DIR}/install.sh
)

add_test(
  NAME keen-pbr-uninstall-cleanup
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-uninstall-cleanup.sh
    ${CMAKE_SOURCE_DIR}
)

add_test(
  NAME keen-pbr-netfilter-hook-signals
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-netfilter-hook-signals.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/ndm/netfilter.d/50-keen-pbr-routing.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-startup-guard.sh
    ${CMAKE_SOURCE_DIR}/packages/openwrt/keen-pbr/files/etc/init.d/keen-pbr
    ${CMAKE_SOURCE_DIR}/packages/openwrt/keen-pbr/files/usr/lib/keen-pbr/firewall.sh
    ${CMAKE_SOURCE_DIR}/packages/openwrt/keen-pbr/files/etc/hotplug.d/firewall/70-keen-pbr
)

add_test(
  NAME keen-pbr-keenetic-fastnat-lifecycle
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-keenetic-fastnat-lifecycle.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/prerm
)

add_test(
  NAME keen-pbr-service-start-environment
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-service-start-environment.sh
    ${CMAKE_SOURCE_DIR}
)

add_test(
  NAME keen-pbr-keenetic-iptables-wait
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-keenetic-iptables-wait.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr
)

add_test(
  NAME keen-pbr-keenetic-startup-dependencies
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-keenetic-startup-dependencies.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr
)

add_test(
  NAME keen-pbr-keenetic-meta-udp443-cleanup
  COMMAND /bin/sh
    ${CMAKE_SOURCE_DIR}/tests/package_it/run-keenetic-meta-udp443-cleanup.sh
    ${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr
)

set_target_properties(keen-pbr-tests PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)

target_compile_definitions(keen-pbr-tests PRIVATE
  KEEN_PBR3_TESTING
  KEEN_PBR_DEFAULT_CONFIG_PATH="${KEEN_PBR_DEFAULT_CONFIG_PATH}"
  KEEN_PBR_OPENAPI_PATH="${CMAKE_SOURCE_DIR}/docs/openapi.yaml"
  KEEN_PBR_NFQWS_STRATEGY_ROOT="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies"
  KEEN_PBR_RESCUE_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-update.sh"
  KEEN_PBR_RESCUE_STARTUP_GUARD_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-startup-guard.sh"
  KEEN_PBR_SSH_BOOT_GUARD_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/ssh-boot-guard.sh"
  KEEN_PBR_UPDATE_LOCK_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/update-lock.sh"
  KEEN_PBR_PORTABLE_STAT_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/portable-stat.sh"
  KEEN_PBR_TRANSPORT_INIT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/init.d/S79transport-manager"
  KEEN_PBR_INSTALL_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/install.sh"
  KEEN_PBR_POSTINST_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/postinst"
  KEEN_PBR_POSTRM_SCRIPT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/postrm"
  KEEN_PBR_KEENETIC_DNSMASQ_HELPER_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh"
  KEEN_PBR_KEENETIC_INIT_PATH="${CMAKE_SOURCE_DIR}/packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr"
  KEEN_PBR_OPENWRT_DNSMASQ_HELPER_PATH="${CMAKE_SOURCE_DIR}/packages/openwrt/keen-pbr/files/usr/lib/keen-pbr/dnsmasq.sh"
  KEEN_PBR_OPENWRT_UCI_HELPER_PATH="${CMAKE_SOURCE_DIR}/packages/openwrt/keen-pbr/files/usr/lib/keen-pbr/uci.sh"
  KEEN_PBR_DEBIAN_DNSMASQ_HELPER_PATH="${CMAKE_SOURCE_DIR}/packages/debian/files/usr/lib/keen-pbr/dnsmasq.sh"
)

# Reuse include paths from the main target so generated headers such as
# <keen-pbr/version.hpp> are always visible to tests.
target_include_directories(keen-pbr-tests PRIVATE
  $<TARGET_PROPERTY:keen-pbr,INCLUDE_DIRECTORIES>
)

target_include_directories(keen-pbr-tests PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/doctest
  ${CMAKE_SOURCE_DIR}/third_party/nlohmann_json/include
  ${LIBNL_INCLUDE_DIRS}
  ${LIBNL_ROUTE_INCLUDE_DIRS}
)

target_link_libraries(keen-pbr-tests PRIVATE
  keen-pbr-intercept
  keen-pbr-doh
  nlohmann_json::nlohmann_json
  ${KEEN_PBR_CURL_TARGET}
  PkgConfig::ZLIB
  PkgConfig::LIBNL
  PkgConfig::LIBNL_ROUTE
  cpptrace::cpptrace
  fmt::fmt-header-only
  keen_pbr_libunwind
  ${LIBRESOLV}
)
keen_pbr_apply_project_options(keen-pbr-tests)

add_executable(crash-diagnostics-smoke
  crash_diagnostics_smoke.cpp
  ../src/crash/crash_diagnostics.cpp
)
set_target_properties(crash-diagnostics-smoke PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(crash-diagnostics-smoke PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
)
target_link_libraries(crash-diagnostics-smoke PRIVATE
  cpptrace::cpptrace
  keen_pbr_libunwind
)
keen_pbr_apply_project_options(crash-diagnostics-smoke)
add_test(NAME keen-pbr-tests COMMAND keen-pbr-tests)
add_test(NAME crash-diagnostics-smoke COMMAND crash-diagnostics-smoke)

# Existing fixtures use loopback ports and some process-global paths. CTest
# must run them from the same directory as `make test`, even with `ctest -j`.
# Keep manual aggregates, fuzzers and the privileged netns harness separate.
get_property(_keen_pbr_tests DIRECTORY PROPERTY TESTS)
foreach(_test IN LISTS _keen_pbr_tests)
  set_tests_properties(${_test} PROPERTIES
    WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}"
    RUN_SERIAL TRUE
    TIMEOUT 1800)
  if(TARGET ${_test})
    set_tests_properties(${_test} PROPERTIES LABELS "native")
  else()
    set_tests_properties(${_test} PROPERTIES LABELS "package-dns" TIMEOUT 180)
  endif()
endforeach()
if(TEST keen-pbr-probe-ip-handoff)
  set_tests_properties(keen-pbr-probe-ip-handoff PROPERTIES LABELS native TIMEOUT 90)
endif()
set_tests_properties(
  keen-pbr-netfilter-hook-signals
  keen-pbr-service-start-environment
  keen-pbr-keenetic-iptables-wait
  keen-pbr-keenetic-startup-dependencies
  keen-pbr-keenetic-meta-udp443-cleanup
  PROPERTIES LABELS "package-lifecycle")
# This fixture exercises root-owned metadata checks in the real shell helper.
# A non-root host skips it explicitly; release CI also runs it as root in its
# existing BusyBox container step. It does not need a privileged container.
set_tests_properties(keen-pbr-netfilter-hook-signals PROPERTIES SKIP_RETURN_CODE 77)

if(LIBATOMIC)
  target_link_libraries(keen-pbr-tests PRIVATE ${LIBATOMIC})
endif()

if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-tests PRIVATE stdc++fs)
endif()

target_compile_definitions(keen-pbr-tests PRIVATE USE_KEENETIC_API)

if(WITH_API)
  target_compile_definitions(keen-pbr-tests PRIVATE WITH_API)
  target_sources(keen-pbr-tests PRIVATE
    test_api_health_routing.cpp
    test_api_reload.cpp
    test_api_lists_refresh.cpp
    test_list_query.cpp
    test_list_hints.cpp
    test_api_notifications.cpp
    test_list_refresh_request.cpp
    test_api_catalog_setup.cpp
    test_build_identity.cpp
    test_api_nfqws.cpp
    test_runtime_outbound_state.cpp
    test_ndms_web_endpoint.cpp
    test_ndms_credential_generation.cpp
    test_trusted_local_connection.cpp
    test_local_password_hash.cpp
    ../src/api/server.cpp
    ../src/api/local_password_hash.cpp
    ../src/api/trusted_local_connection.cpp
    ../src/api/connection_query.cpp
    ../src/api/auth_runtime.cpp
    ../src/api/keenetic_auth.cpp
    ../src/api/ndw4.cpp
    ../src/api/entware_auth.cpp
    ../src/keenetic/ndms_web_endpoint.cpp
    ../src/keenetic/ndms_credential_generation.cpp
    ../src/api/sse_broadcaster.cpp
    ../src/api/status_stream.cpp
    ../src/api/health_response.cpp
    ../src/api/handler_status_events.cpp
    ../src/api/handler_health_service.cpp
    ../src/api/handler_health_routing.cpp
    ../src/api/handler_reload.cpp
    ../src/api/handler_lists_refresh.cpp
    ../src/api/handler_lists_query.cpp
    ../src/api/handler_list_hints.cpp
    ../src/lists/list_hints.cpp
    ../src/api/handler_list_preview.cpp
    test_api_list_preview.cpp
    ../src/api/handler_logs.cpp
    ../src/api/handler_remote_access.cpp
    ../src/api/handler_ndms_names.cpp
    ../src/api/handler_ndms_native_delete.cpp
    ../src/api/handler_ndms_native_import.cpp
    ../src/api/handler_ndms_native_tombstone_forget.cpp
    ../src/api/handler_runtime_interfaces.cpp
    ../src/api/handler_runtime_inventory.cpp
    ../src/api/handler_runtime_outbounds.cpp
    ../src/api/handler_tunnel_probe.cpp
    ../src/api/handler_diagnostic_tasks.cpp
    ../src/api/handler_dependency_analysis.cpp
    ../src/api/handler_transports.cpp
    ../src/api/handler_subscriptions.cpp
    ../src/api/subscription_transport_update.cpp
    ../src/api/handler_transport_exit_check.cpp
    ../src/health/exit_address_check.cpp
    ../src/health/routing_http_probe.cpp
    ../src/api/transport_manager_endpoint.cpp
    ../src/api/handler_registry_check.cpp
    ../src/api/handler_test_routing.cpp
    ../src/api/handler_rule_counters.cpp
    ../src/firewall/rule_counter_evidence.cpp
    ../src/routing/policy_rule_evidence.cpp
    ../src/api/handler_dns_test.cpp
    ../src/api/handler_connections.cpp
    ../src/api/handler_nfqws.cpp
    ../src/api/handler_router_info.cpp
    ../src/api/handler_config.cpp
    ../src/api/handler_catalog.cpp
    ../src/api/handler_catalog_setup.cpp
    ../src/api/handler_geo.cpp
    ../src/api/handler_naive.cpp
    ../src/api/handler_backup.cpp
    ../src/api/handlers.cpp
    ../src/health/runtime_interface_inventory.cpp
    ../src/health/runtime_outbound_state.cpp
    ../src/log/file_sink.cpp
  )
  if(KEEN_PBR_HAS_CRYPT_R)
    set_property(SOURCE ../src/api/entware_auth.cpp test_api_auth.cpp APPEND PROPERTY COMPILE_DEFINITIONS KEEN_PBR_HAS_CRYPT_R)
  endif()
  target_link_libraries(keen-pbr-tests PRIVATE
    PkgConfig::KEEN_PBR_AUTH ${KEEN_PBR_CRYPT}
    httplib::httplib
    Threads::Threads
  )
  if(HTTPLIB_ANL_LIB)
    target_link_libraries(keen-pbr-tests PRIVATE ${HTTPLIB_ANL_LIB})
  endif()
endif()

add_executable(keen-pbr-firewall-it
  firewall_integration_main.cpp
  ../src/cache/cache_manager.cpp
  ../src/lists/list_source_decoder.cpp
  ../src/config/config.cpp
  ../src/config/config_writer.cpp
  ../src/config/list_parser.cpp
  ../src/config/routing_state.cpp
  ../src/dns/dns_router.cpp
  ../src/dns/dns_probe_server.cpp
  ../src/dns/dns_server.cpp
  ../src/dns/keenetic_dns.cpp
  ../src/firewall/firewall.cpp
  ../src/firewall/firewall_runtime.cpp
  ../src/firewall/firewall_verifier.cpp
  ../src/firewall/iptables.cpp
  ../src/firewall/ppe_deoffload.cpp
  ../src/firewall/ttl_bypass.cpp
  ../src/firewall/iptables_verifier.cpp
  ../src/firewall/ipset_restore_pipe.cpp
  ../src/firewall/nft_batch_pipe.cpp
  ../src/firewall/nftables.cpp
  ../src/firewall/nftables_verifier.cpp
  ../src/firewall/port_spec_util.cpp
  ../src/health/circuit_breaker.cpp
  ../src/health/routing_health_checker.cpp
  ../src/health/url_tester.cpp
  ../src/http/http_client.cpp
  ../src/http/http_transport.cpp
  ../src/http/curl_runtime.cpp
  ../src/keenetic/ndms_rci_json_resource.cpp
  ../src/keenetic/ndms_version_resource.cpp
  ../src/keenetic/ndms_version_resource_production.cpp
  ../src/keenetic/ndms_version_projection.cpp
  ../src/keenetic/ndms_version_projection_production.cpp
  ../src/lists/kernel_set_tester.cpp
  ../src/lists/list_set_usage.cpp
  ../src/lists/list_shrink_guard.cpp
  ../src/lists/list_streamer.cpp
  ../src/lists/srs_decoder.cpp
  ../src/log/logger.cpp
  ../src/log/trace.cpp
  ../src/routing/firewall_state.cpp
  ../src/routing/netlink.cpp
  ../src/routing/raw_rtnetlink_codec.cpp
  ../src/routing/policy_rule.cpp
  ../src/routing/route_table.cpp
  ../src/routing/routing_verifier.cpp
  ../src/routing/target.cpp
  ../src/runtime/nfqws_runtime_contract.cpp
  ../src/util/blocking_executor.cpp
  ../src/util/firewall_backend_utils.cpp
  ../src/util/ipv6_support.cpp
  ../src/util/last_command_failure.cpp
  ../src/util/network_routes.cpp
  ../src/util/nfqws_validator.cpp
  ../src/util/system_info.cpp
  ../src/util/traced_mutex.cpp
)
set_target_properties(keen-pbr-firewall-it PROPERTIES
  CXX_STANDARD 17
  CXX_STANDARD_REQUIRED YES
  CXX_EXTENSIONS NO
)
target_include_directories(keen-pbr-firewall-it PRIVATE
  $<TARGET_PROPERTY:keen-pbr,INCLUDE_DIRECTORIES>
)
target_include_directories(keen-pbr-firewall-it PRIVATE
  ${KEEN_PBR_GENERATED_INCLUDE_DIR}
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/src
  ${CMAKE_SOURCE_DIR}/third_party/nlohmann_json/include
  ${LIBNL_INCLUDE_DIRS}
  ${LIBNL_ROUTE_INCLUDE_DIRS}
)
target_link_libraries(keen-pbr-firewall-it PRIVATE
  nlohmann_json::nlohmann_json
  ${KEEN_PBR_CURL_TARGET}
  PkgConfig::ZLIB
  PkgConfig::LIBNL
  PkgConfig::LIBNL_ROUTE
  cpptrace::cpptrace
  fmt::fmt-header-only
  keen_pbr_libunwind
  ${LIBRESOLV}
  Threads::Threads
)
target_compile_definitions(keen-pbr-firewall-it PRIVATE USE_KEENETIC_API)
if(LIBATOMIC)
  target_link_libraries(keen-pbr-firewall-it PRIVATE ${LIBATOMIC})
endif()
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
  target_link_libraries(keen-pbr-firewall-it PRIVATE stdc++fs)
endif()

if(ENABLE_THREAD_SAFETY_ANALYSIS AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set(THREAD_SAFETY_SMOKE_SCRIPT "${CMAKE_CURRENT_BINARY_DIR}/thread_safety_smoke.cmake")
  file(WRITE "${THREAD_SAFETY_SMOKE_SCRIPT}" [=[
execute_process(
  COMMAND
    "${CLANG_CXX}"
    -std=c++17
    -I
    "${PROJECT_ROOT}/include"
    -Wthread-safety
    -Werror=thread-safety
    -fsyntax-only
    "${SOURCE_FILE}"
  RESULT_VARIABLE smoke_result
  OUTPUT_VARIABLE smoke_stdout
  ERROR_VARIABLE smoke_stderr
)

set(smoke_output "${smoke_stdout}${smoke_stderr}")

if(smoke_result EQUAL 0)
  message(FATAL_ERROR "Thread-safety smoke test unexpectedly compiled cleanly.\n${smoke_output}")
endif()

string(FIND "${smoke_output}" "requires holding" smoke_match)
if(smoke_match EQUAL -1)
  message(FATAL_ERROR "Thread-safety smoke test failed for an unexpected reason.\n${smoke_output}")
endif()
]=])

  add_custom_target(thread-safety-smoke
    COMMAND ${CMAKE_COMMAND}
      -DCLANG_CXX=${CMAKE_CXX_COMPILER}
      -DPROJECT_ROOT=${CMAKE_SOURCE_DIR}
      -DSOURCE_FILE=${CMAKE_CURRENT_SOURCE_DIR}/thread_safety_negative.cpp
      -P ${THREAD_SAFETY_SMOKE_SCRIPT}
    COMMENT "Checking that thread-safety analysis rejects an unlocked access"
    VERBATIM
  )
endif()

# Roadmap: «P1. Добавить fuzzing после санитайзеров. Отдельные libFuzzer targets
# сначала для `.srs` …»
#
# Мишени собираются только по явной опции и только Clang: libFuzzer — часть
# Clang, а санитайзеры и инструментация покрытия не должны попадать ни в
# router/IPK binary, ни в обычный тестовый прогон.
option(KEEN_PBR_FUZZ "Build libFuzzer targets (requires Clang)" OFF)

if(KEEN_PBR_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "KEEN_PBR_FUZZ requires Clang; libFuzzer is not available in GCC.")
  endif()

  add_executable(keen-pbr-fuzz-srs
    fuzz/fuzz_srs_decoder.cpp
    ../src/lists/srs_decoder.cpp
  )
  set_target_properties(keen-pbr-fuzz-srs PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED YES
    CXX_EXTENSIONS NO
  )
  target_include_directories(keen-pbr-fuzz-srs PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/include
  )
  target_link_libraries(keen-pbr-fuzz-srs PRIVATE PkgConfig::ZLIB)
  target_compile_options(keen-pbr-fuzz-srs PRIVATE
    -fsanitize=fuzzer,address,undefined
    -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer
    -g
  )
  target_link_options(keen-pbr-fuzz-srs PRIVATE
    -fsanitize=fuzzer,address,undefined
  )

  # Вторая мишень: JSON-конфигурация. Пользователь правит её руками,
  # восстанавливает из резервной копии и переносит между версиями.
  add_executable(keen-pbr-fuzz-config
    fuzz/fuzz_config_parser.cpp
    ../src/config/config.cpp
    ../src/config/list_parser.cpp
    ../src/firewall/port_spec_util.cpp
    ../src/dns/dns_server.cpp
    ../src/dns/dns_probe_server.cpp
    ../src/util/system_info.cpp
    ../src/http/http_client.cpp
    ../src/http/http_transport.cpp
    ../src/http/curl_runtime.cpp
    ../src/keenetic/ndms_rci_json_resource.cpp
    ../src/keenetic/ndms_version_resource.cpp
    ../src/keenetic/ndms_version_resource_production.cpp
    ../src/keenetic/ndms_version_projection.cpp
    ../src/keenetic/ndms_version_projection_production.cpp
    ../src/log/logger.cpp
    ../src/log/trace.cpp
    ../src/util/traced_mutex.cpp
  )
  set_target_properties(keen-pbr-fuzz-config PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED YES
    CXX_EXTENSIONS NO
  )
  target_include_directories(keen-pbr-fuzz-config PRIVATE
    ${KEEN_PBR_GENERATED_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/include
  )
  target_link_libraries(keen-pbr-fuzz-config PRIVATE
    nlohmann_json::nlohmann_json
    fmt::fmt-header-only
    ${KEEN_PBR_CURL_TARGET}
    PkgConfig::ZLIB
    Threads::Threads
  )
  target_compile_options(keen-pbr-fuzz-config PRIVATE
    -fsanitize=fuzzer,address,undefined
    -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer
    -g
  )
  target_link_options(keen-pbr-fuzz-config PRIVATE
    -fsanitize=fuzzer,address,undefined
  )

  # Третья мишень: текстовый список. Самый внешний вход из всех — скачивается
  # по URL из чужого каталога, содержимое не контролирует никто из нас.
  add_executable(keen-pbr-fuzz-list
    fuzz/fuzz_list_parser.cpp
    ../src/config/list_parser.cpp
    ../src/log/logger.cpp
    ../src/log/trace.cpp
    ../src/util/traced_mutex.cpp
  )
  set_target_properties(keen-pbr-fuzz-list PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED YES
    CXX_EXTENSIONS NO
  )
  target_include_directories(keen-pbr-fuzz-list PRIVATE
    ${KEEN_PBR_GENERATED_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/include
  )
  target_link_libraries(keen-pbr-fuzz-list PRIVATE
    nlohmann_json::nlohmann_json
    fmt::fmt-header-only
    Threads::Threads
  )
  target_compile_options(keen-pbr-fuzz-list PRIVATE
    -fsanitize=fuzzer,address,undefined
    -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer
    -g
  )
  target_link_options(keen-pbr-fuzz-list PRIVATE
    -fsanitize=fuzzer,address,undefined
  )

  # Четвёртая мишень: разбор вывода iptables-save. Вход не пользовательский, а
  # от чужой программы: версия iptables на роутере не наша, а на BusyBox вывод
  # бывает урезанным.
  add_executable(keen-pbr-fuzz-iptables
    fuzz/fuzz_iptables_parser.cpp
    ../src/firewall/iptables_verifier.cpp
    ../src/firewall/port_spec_util.cpp
    ../src/log/logger.cpp
    ../src/log/trace.cpp
    ../src/util/traced_mutex.cpp
  )
  set_target_properties(keen-pbr-fuzz-iptables PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED YES
    CXX_EXTENSIONS NO
  )
  target_include_directories(keen-pbr-fuzz-iptables PRIVATE
    ${KEEN_PBR_GENERATED_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/include
  )
  target_link_libraries(keen-pbr-fuzz-iptables PRIVATE
    nlohmann_json::nlohmann_json
    fmt::fmt-header-only
    Threads::Threads
  )
  target_compile_options(keen-pbr-fuzz-iptables PRIVATE
    -fsanitize=fuzzer,address,undefined
    -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer
    -g
  )
  target_link_options(keen-pbr-fuzz-iptables PRIVATE
    -fsanitize=fuzzer,address,undefined
  )

  # Пятая мишень: снимок conntrack. Разбор достигается через штатный внедряемый
  # SnapshotReader — тот же, которым пользуются существующие тесты, — поэтому
  # выносить внутреннюю функцию из анонимного пространства имён не потребовалось.
  add_executable(keen-pbr-fuzz-conntrack
    fuzz/fuzz_conntrack_parser.cpp
    ../src/runtime/conntrack_manager.cpp
    ../src/log/logger.cpp
    ../src/log/trace.cpp
    ../src/util/traced_mutex.cpp
  )
  set_target_properties(keen-pbr-fuzz-conntrack PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED YES
    CXX_EXTENSIONS NO
  )
  target_include_directories(keen-pbr-fuzz-conntrack PRIVATE
    ${KEEN_PBR_GENERATED_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/include
  )
  target_link_libraries(keen-pbr-fuzz-conntrack PRIVATE
    nlohmann_json::nlohmann_json
    fmt::fmt-header-only
    Threads::Threads
  )
  target_compile_options(keen-pbr-fuzz-conntrack PRIVATE
    -fsanitize=fuzzer,address,undefined
    -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer
    -g
  )
  target_link_options(keen-pbr-fuzz-conntrack PRIVATE
    -fsanitize=fuzzer,address,undefined
  )
endif()
