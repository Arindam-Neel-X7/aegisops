"""Task5.13-C1 contracts only. No collector/runtime/service execution."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest
from pydantic import ValidationError

from app.rca import observability_contracts as oc

# Exact approved shape/raw cases, embedded for standalone CI; no workspace paths.
_ORACLES = json.loads(
    '{"task":"5.13-A1-R1","purpose":"Declarative specification qualification, not C1 implementation results","example_authority":"Synthetic typed shape examples only; no actual business capture, trusted source or MATCH provenance is claimed by these example values.","schema_cases":[{"id":"C513R1-001","name":"Closed typed example: FieldAvailability","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"FieldAvailability","payload":{"value":0,"reason":null},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-002","name":"Unknown top-level key: FieldAvailability","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"FieldAvailability","payload":{"value":0,"reason":null,"unexpected":"must-reject"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-003","name":"Closed typed example: RCAObserverConfig","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverConfig","payload":{"schema_version":"rca-observability-config/1.0","enabled":false,"max_operation_records":256,"max_failure_records":128,"max_active_spans":128,"max_record_bytes":8192,"max_retained_bytes":3145728,"max_pending_sync":64,"max_pending_async":64,"max_pending_bytes_per_sink":1048576,"max_resource_records":64,"max_resource_record_bytes":2048,"max_ledger_bytes":4194304,"max_message_chars":256,"max_identifier_chars":128,"max_environment_chars":64,"max_version_chars":64,"max_correlation_id_chars":128,"max_sink_workers_sync_per_process":1,"max_sink_loop_threads_per_process":1,"max_concurrent_async_callbacks":1,"max_collectors_per_process":16,"drain_budget_seconds":0.25,"max_drain_budget_seconds":1.0,"max_sink_attempts":1,"counter_max":9223372036854775807},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-004","name":"Unknown top-level key: RCAObserverConfig","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverConfig","payload":{"schema_version":"rca-observability-config/1.0","enabled":false,"max_operation_records":256,"max_failure_records":128,"max_active_spans":128,"max_record_bytes":8192,"max_retained_bytes":3145728,"max_pending_sync":64,"max_pending_async":64,"max_pending_bytes_per_sink":1048576,"max_resource_records":64,"max_resource_record_bytes":2048,"max_ledger_bytes":4194304,"max_message_chars":256,"max_identifier_chars":128,"max_environment_chars":64,"max_version_chars":64,"max_correlation_id_chars":128,"max_sink_workers_sync_per_process":1,"max_sink_loop_threads_per_process":1,"max_concurrent_async_callbacks":1,"max_collectors_per_process":16,"drain_budget_seconds":0.25,"max_drain_budget_seconds":1.0,"max_sink_attempts":1,"counter_max":9223372036854775807,"unexpected":"must-reject"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-005","name":"Closed typed example: RCAObservationProvenance","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObservationProvenance","payload":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_available"},"native_attempt_id":{"value":null,"reason":"not_available"}},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-006","name":"Unknown top-level key: RCAObservationProvenance","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObservationProvenance","payload":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_available"},"native_attempt_id":{"value":null,"reason":"not_available"},"unexpected":"must-reject"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-007","name":"Closed typed example: RCAOperationRecord","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAOperationRecord","payload":{"schema_version":"rca-operation/1.0","operation_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","parent_operation_id":{"value":null,"reason":"not_applicable"},"operation":"score.compute","route":"ENGINE_COMPUTE","attempt_number":{"value":null,"reason":"not_applicable"},"provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_applicable"},"native_attempt_id":{"value":null,"reason":"not_applicable"}},"started_utc":"2026-12-16T00:00:00Z","ended_utc":"2026-12-16T00:00:00Z","start_monotonic_ns":100,"end_monotonic_ns":160,"elapsed_ns":60,"timing_scope":"exclusive-call","status":"SUCCESS","business_reason":{"value":null,"reason":"not_available"},"provider_id":{"value":null,"reason":"not_available"},"request_index":{"value":null,"reason":"not_available"},"page_index":{"value":null,"reason":"not_available"},"network_send_started":{"value":null,"reason":"not_available"},"reported_failure_count":{"value":null,"reason":"not_available"}},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-008","name":"Unknown top-level key: RCAOperationRecord","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAOperationRecord","payload":{"schema_version":"rca-operation/1.0","operation_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","parent_operation_id":{"value":null,"reason":"not_applicable"},"operation":"score.compute","route":"ENGINE_COMPUTE","attempt_number":{"value":null,"reason":"not_applicable"},"provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_applicable"},"native_attempt_id":{"value":null,"reason":"not_applicable"}},"started_utc":"2026-12-16T00:00:00Z","ended_utc":"2026-12-16T00:00:00Z","start_monotonic_ns":100,"end_monotonic_ns":160,"elapsed_ns":60,"timing_scope":"exclusive-call","status":"SUCCESS","business_reason":{"value":null,"reason":"not_available"},"provider_id":{"value":null,"reason":"not_available"},"request_index":{"value":null,"reason":"not_available"},"page_index":{"value":null,"reason":"not_available"},"network_send_started":{"value":null,"reason":"not_available"},"reported_failure_count":{"value":null,"reason":"not_available"},"unexpected":"must-reject"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-009","name":"Closed typed example: RCAFailureRecord","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAFailureRecord","payload":{"schema_version":"rca-failure/1.0","operation_id":"11111111-1111-4111-8111-111111111111","failure_code":"SCORING_FAILURE","failure_type":"Exception","message":"RCA operation failed","provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_available"},"native_attempt_id":{"value":null,"reason":"not_available"}},"recoverability":{"value":null,"reason":"not_available"}},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-010","name":"Unknown top-level key: RCAFailureRecord","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAFailureRecord","payload":{"schema_version":"rca-failure/1.0","operation_id":"11111111-1111-4111-8111-111111111111","failure_code":"SCORING_FAILURE","failure_type":"Exception","message":"RCA operation failed","provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_available"},"native_attempt_id":{"value":null,"reason":"not_available"}},"recoverability":{"value":null,"reason":"not_available"},"unexpected":"must-reject"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-011","name":"Closed typed example: RCAObserverSnapshot","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverSnapshot","payload":{"schema_version":"rca-observer-snapshot/1.0","collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","operations":[],"failures":[],"resources":[],"active_operations":[],"admitted_counts":{"input.validate_delivery":0,"input.validate_handoff":0,"input.revalidate_computation":0,"context.admission":0,"context.assembly":0,"context.topology_read":0,"provider.metrics_read":0,"provider.evidence_read":0,"provider.metric_attempt":0,"provider.evidence_attempt":0,"candidate.generate":0,"score.compute":0,"ranking.decide":0,"explanation.build":0,"explanation.validate":0,"result.bind":0,"lifecycle.execute_delivery_lifecycle":0,"lifecycle.execute_reanalysis_lifecycle":0,"lifecycle.resume_request_lifecycle":0,"persistence.transaction":0,"persistence.claim_rca_request":0,"persistence.bind_request_context":0,"persistence.register_or_link_analysis":0,"persistence.commit_analysis_result":0,"persistence.record_recoverable_attempt_failure":0,"read.transaction":0,"read.read_current_incident_rca":0,"read.read_incident_revision_rca":0,"read.read_analysis":0,"read.list_incident_rca_history":0,"read.read_analysis_evidence_page":0,"read.export_current_phase6_handoff":0,"read.export_phase6_handoff_for_analysis":0,"projection.project_persisted_analysis_to_read_view":0,"projection.project_evidence_page":0,"projection.project_history_item":0,"projection.phase6":0,"runtime.delivery":0,"runtime.offset_commit_attempt":0,"runtime.close":0,"evaluation.trial":0,"evaluation.worker_attempt":0,"evaluation.reduce":0,"evaluation.verify":0,"runtime.transaction":0},"local_drop_counts":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"delivery_counts":{"sync":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}},"async":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}}},"retained_bytes":0,"cardinality_status":"COMPLETE","loss_reason":[],"counter_overflow":false,"closed":true},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-012","name":"Unknown top-level key: RCAObserverSnapshot","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverSnapshot","payload":{"schema_version":"rca-observer-snapshot/1.0","collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","operations":[],"failures":[],"resources":[],"active_operations":[],"admitted_counts":{"input.validate_delivery":0,"input.validate_handoff":0,"input.revalidate_computation":0,"context.admission":0,"context.assembly":0,"context.topology_read":0,"provider.metrics_read":0,"provider.evidence_read":0,"provider.metric_attempt":0,"provider.evidence_attempt":0,"candidate.generate":0,"score.compute":0,"ranking.decide":0,"explanation.build":0,"explanation.validate":0,"result.bind":0,"lifecycle.execute_delivery_lifecycle":0,"lifecycle.execute_reanalysis_lifecycle":0,"lifecycle.resume_request_lifecycle":0,"persistence.transaction":0,"persistence.claim_rca_request":0,"persistence.bind_request_context":0,"persistence.register_or_link_analysis":0,"persistence.commit_analysis_result":0,"persistence.record_recoverable_attempt_failure":0,"read.transaction":0,"read.read_current_incident_rca":0,"read.read_incident_revision_rca":0,"read.read_analysis":0,"read.list_incident_rca_history":0,"read.read_analysis_evidence_page":0,"read.export_current_phase6_handoff":0,"read.export_phase6_handoff_for_analysis":0,"projection.project_persisted_analysis_to_read_view":0,"projection.project_evidence_page":0,"projection.project_history_item":0,"projection.phase6":0,"runtime.delivery":0,"runtime.offset_commit_attempt":0,"runtime.close":0,"evaluation.trial":0,"evaluation.worker_attempt":0,"evaluation.reduce":0,"evaluation.verify":0,"runtime.transaction":0},"local_drop_counts":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"delivery_counts":{"sync":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}},"async":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}}},"retained_bytes":0,"cardinality_status":"COMPLETE","loss_reason":[],"counter_overflow":false,"closed":true,"unexpected":"must-reject"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-013","name":"Closed typed example: RCAResourceOwnershipRecord","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAResourceOwnershipRecord","payload":{"schema_version":"rca-resource/1.0","resource_id":"11111111-1111-4111-8111-111111111111","resource_kind":"sync_sink_thread","owner_id":"11111111-1111-4111-8111-111111111111","operation_id":{"value":null,"reason":"not_applicable"},"child_id":{"value":null,"reason":"not_applicable"},"launched_pid":{"value":null,"reason":"not_applicable"},"worker_pid":{"value":null,"reason":"not_applicable"},"created_at":"2026-12-16T00:00:00Z","cleanup_attempt_count":1,"stop_attempted":true,"completion":"COMPLETED","availability_reason":null},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-014","name":"Unknown top-level key: RCAResourceOwnershipRecord","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAResourceOwnershipRecord","payload":{"schema_version":"rca-resource/1.0","resource_id":"11111111-1111-4111-8111-111111111111","resource_kind":"sync_sink_thread","owner_id":"11111111-1111-4111-8111-111111111111","operation_id":{"value":null,"reason":"not_applicable"},"child_id":{"value":null,"reason":"not_applicable"},"launched_pid":{"value":null,"reason":"not_applicable"},"worker_pid":{"value":null,"reason":"not_applicable"},"created_at":"2026-12-16T00:00:00Z","cleanup_attempt_count":1,"stop_attempted":true,"completion":"COMPLETED","availability_reason":null,"unexpected":"must-reject"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-015","name":"Closed typed example: RCAReproducibilityLedger","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAReproducibilityLedger","payload":{"schema_version":"rca-reproducibility/1.0","comparison_id":"11111111-1111-4111-8111-111111111111","comparison_mode":"RETAINED_CHECKPOINT","input_pins":{"left":{"tenant_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"environment":{"value":"fixture","reason":null},"incident_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"incident_revision":{"value":1,"reason":null},"incident_revision_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"handoff_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"input_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"runtime_package_manifest_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"tenant_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"environment":{"value":"fixture","reason":null},"incident_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"incident_revision":{"value":1,"reason":null},"incident_revision_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"handoff_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"input_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"runtime_package_manifest_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"context_pins":{"left":{"context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"admitted_context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"topology_version":{"value":"fixture","reason":null}},"right":{"context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"admitted_context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"topology_version":{"value":"fixture","reason":null}}},"config_pins":{"left":{"policy_version":{"value":"fixture","reason":null},"policy_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"algorithm_version":{"value":"fixture","reason":null}},"right":{"policy_version":{"value":"fixture","reason":null},"policy_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"algorithm_version":{"value":"fixture","reason":null}}},"code_pins":{"left":{"code_revision":{"value":"1111111111111111111111111111111111111111","reason":null},"executed_source_bundle_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"code_revision":{"value":"1111111111111111111111111111111111111111","reason":null},"executed_source_bundle_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"dependency_pins":{"left":{"python_version":{"value":"fixture","reason":null},"poetry_lock_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"python_version":{"value":"fixture","reason":null},"poetry_lock_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"semantic_output_pins":{"left":{"context_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"analysis_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"result_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"phase6_eligible":{"value":false,"reason":null},"phase6_payload_sha256":{"value":null,"reason":"not_applicable"},"phase6_fingerprint":{"value":null,"reason":"not_applicable"}},"right":{"context_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"analysis_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"result_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"phase6_eligible":{"value":false,"reason":null},"phase6_payload_sha256":{"value":null,"reason":"not_applicable"},"phase6_fingerprint":{"value":null,"reason":"not_applicable"}}},"volatile_observations":{"left":{"snapshot":{"value":{"artifact_key":"left_snapshot","artifact_sha256":"1111111111111111111111111111111111111111111111111111111111111111","artifact_bytes":1024,"collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","cardinality_status":"COMPLETE"},"reason":null},"assembly_diagnostic_sha256":{"value":null,"reason":"not_available"},"capture_started_utc":{"value":"2026-12-16T00:00:00Z","reason":null},"capture_ended_utc":{"value":"2026-12-16T00:00:01Z","reason":null},"measured_scope_ns":{"value":60,"reason":null},"source_receipt_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"snapshot":{"value":{"artifact_key":"right_snapshot","artifact_sha256":"1111111111111111111111111111111111111111111111111111111111111111","artifact_bytes":1024,"collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","cardinality_status":"COMPLETE"},"reason":null},"assembly_diagnostic_sha256":{"value":null,"reason":"not_available"},"capture_started_utc":{"value":"2026-12-16T00:00:00Z","reason":null},"capture_ended_utc":{"value":"2026-12-16T00:00:01Z","reason":null},"measured_scope_ns":{"value":60,"reason":null},"source_receipt_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"operation_cardinalities":{"left":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"right":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"expected_relation":"EQUAL","fixture_id":"C1-empty-structural-example","status":"MATCH"},"cleanup_summary":{"left":{"expected_started":{"value":0,"reason":null},"matched_owners":{"value":0,"reason":null},"completed":{"value":0,"reason":null},"pending":{"value":0,"reason":null},"status":"COMPLETE"},"right":{"expected_started":{"value":0,"reason":null},"matched_owners":{"value":0,"reason":null},"completed":{"value":0,"reason":null},"pending":{"value":0,"reason":null},"status":"COMPLETE"}},"comparison_status":"MATCH","unavailable_reason":"NONE"},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-016","name":"Unknown top-level key: RCAReproducibilityLedger","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAReproducibilityLedger","payload":{"schema_version":"rca-reproducibility/1.0","comparison_id":"11111111-1111-4111-8111-111111111111","comparison_mode":"RETAINED_CHECKPOINT","input_pins":{"left":{"tenant_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"environment":{"value":"fixture","reason":null},"incident_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"incident_revision":{"value":1,"reason":null},"incident_revision_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"handoff_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"input_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"runtime_package_manifest_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"tenant_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"environment":{"value":"fixture","reason":null},"incident_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"incident_revision":{"value":1,"reason":null},"incident_revision_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"handoff_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"input_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"runtime_package_manifest_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"context_pins":{"left":{"context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"admitted_context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"topology_version":{"value":"fixture","reason":null}},"right":{"context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"admitted_context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"topology_version":{"value":"fixture","reason":null}}},"config_pins":{"left":{"policy_version":{"value":"fixture","reason":null},"policy_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"algorithm_version":{"value":"fixture","reason":null}},"right":{"policy_version":{"value":"fixture","reason":null},"policy_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"algorithm_version":{"value":"fixture","reason":null}}},"code_pins":{"left":{"code_revision":{"value":"1111111111111111111111111111111111111111","reason":null},"executed_source_bundle_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"code_revision":{"value":"1111111111111111111111111111111111111111","reason":null},"executed_source_bundle_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"dependency_pins":{"left":{"python_version":{"value":"fixture","reason":null},"poetry_lock_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"python_version":{"value":"fixture","reason":null},"poetry_lock_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"semantic_output_pins":{"left":{"context_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"analysis_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"result_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"phase6_eligible":{"value":false,"reason":null},"phase6_payload_sha256":{"value":null,"reason":"not_applicable"},"phase6_fingerprint":{"value":null,"reason":"not_applicable"}},"right":{"context_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"analysis_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"result_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"phase6_eligible":{"value":false,"reason":null},"phase6_payload_sha256":{"value":null,"reason":"not_applicable"},"phase6_fingerprint":{"value":null,"reason":"not_applicable"}}},"volatile_observations":{"left":{"snapshot":{"value":{"artifact_key":"left_snapshot","artifact_sha256":"1111111111111111111111111111111111111111111111111111111111111111","artifact_bytes":1024,"collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","cardinality_status":"COMPLETE"},"reason":null},"assembly_diagnostic_sha256":{"value":null,"reason":"not_available"},"capture_started_utc":{"value":"2026-12-16T00:00:00Z","reason":null},"capture_ended_utc":{"value":"2026-12-16T00:00:01Z","reason":null},"measured_scope_ns":{"value":60,"reason":null},"source_receipt_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"snapshot":{"value":{"artifact_key":"right_snapshot","artifact_sha256":"1111111111111111111111111111111111111111111111111111111111111111","artifact_bytes":1024,"collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","cardinality_status":"COMPLETE"},"reason":null},"assembly_diagnostic_sha256":{"value":null,"reason":"not_available"},"capture_started_utc":{"value":"2026-12-16T00:00:00Z","reason":null},"capture_ended_utc":{"value":"2026-12-16T00:00:01Z","reason":null},"measured_scope_ns":{"value":60,"reason":null},"source_receipt_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"operation_cardinalities":{"left":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"right":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"expected_relation":"EQUAL","fixture_id":"C1-empty-structural-example","status":"MATCH"},"cleanup_summary":{"left":{"expected_started":{"value":0,"reason":null},"matched_owners":{"value":0,"reason":null},"completed":{"value":0,"reason":null},"pending":{"value":0,"reason":null},"status":"COMPLETE"},"right":{"expected_started":{"value":0,"reason":null},"matched_owners":{"value":0,"reason":null},"completed":{"value":0,"reason":null},"pending":{"value":0,"reason":null},"status":"COMPLETE"}},"comparison_status":"MATCH","unavailable_reason":"NONE","unexpected":"must-reject"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-017","name":"Availability both null","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"FieldAvailability","payload":{"value":null,"reason":null},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-018","name":"Availability value and reason both set","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"FieldAvailability","payload":{"value":0,"reason":"not_measured"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-019","name":"Unknown availability reason","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"FieldAvailability","payload":{"value":null,"reason":"invented"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-020","name":"Available false is not absence","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"FieldAvailability","payload":{"value":false,"reason":null},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-021","name":"Boolean cannot be numeric cap","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverConfig","payload":{"schema_version":"rca-observability-config/1.0","enabled":false,"max_operation_records":true,"max_failure_records":128,"max_active_spans":128,"max_record_bytes":8192,"max_retained_bytes":3145728,"max_pending_sync":64,"max_pending_async":64,"max_pending_bytes_per_sink":1048576,"max_resource_records":64,"max_resource_record_bytes":2048,"max_ledger_bytes":4194304,"max_message_chars":256,"max_identifier_chars":128,"max_environment_chars":64,"max_version_chars":64,"max_correlation_id_chars":128,"max_sink_workers_sync_per_process":1,"max_sink_loop_threads_per_process":1,"max_concurrent_async_callbacks":1,"max_collectors_per_process":16,"drain_budget_seconds":0.25,"max_drain_budget_seconds":1.0,"max_sink_attempts":1,"counter_max":9223372036854775807},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-022","name":"Record ceiling plus one","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverConfig","payload":{"schema_version":"rca-observability-config/1.0","enabled":false,"max_operation_records":256,"max_failure_records":128,"max_active_spans":128,"max_record_bytes":8193,"max_retained_bytes":3145728,"max_pending_sync":64,"max_pending_async":64,"max_pending_bytes_per_sink":1048576,"max_resource_records":64,"max_resource_record_bytes":2048,"max_ledger_bytes":4194304,"max_message_chars":256,"max_identifier_chars":128,"max_environment_chars":64,"max_version_chars":64,"max_correlation_id_chars":128,"max_sink_workers_sync_per_process":1,"max_sink_loop_threads_per_process":1,"max_concurrent_async_callbacks":1,"max_collectors_per_process":16,"drain_budget_seconds":0.25,"max_drain_budget_seconds":1.0,"max_sink_attempts":1,"counter_max":9223372036854775807},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-023","name":"Seconds integer token rejected under frozen strict-float rule","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverConfig","payload":{"schema_version":"rca-observability-config/1.0","enabled":false,"max_operation_records":256,"max_failure_records":128,"max_active_spans":128,"max_record_bytes":8192,"max_retained_bytes":3145728,"max_pending_sync":64,"max_pending_async":64,"max_pending_bytes_per_sink":1048576,"max_resource_records":64,"max_resource_record_bytes":2048,"max_ledger_bytes":4194304,"max_message_chars":256,"max_identifier_chars":128,"max_environment_chars":64,"max_version_chars":64,"max_correlation_id_chars":128,"max_sink_workers_sync_per_process":1,"max_sink_loop_threads_per_process":1,"max_concurrent_async_callbacks":1,"max_collectors_per_process":16,"drain_budget_seconds":0,"max_drain_budget_seconds":1.0,"max_sink_attempts":1,"counter_max":9223372036854775807},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-024","name":"Observer retry constant cannot change","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverConfig","payload":{"schema_version":"rca-observability-config/1.0","enabled":false,"max_operation_records":256,"max_failure_records":128,"max_active_spans":128,"max_record_bytes":8192,"max_retained_bytes":3145728,"max_pending_sync":64,"max_pending_async":64,"max_pending_bytes_per_sink":1048576,"max_resource_records":64,"max_resource_record_bytes":2048,"max_ledger_bytes":4194304,"max_message_chars":256,"max_identifier_chars":128,"max_environment_chars":64,"max_version_chars":64,"max_correlation_id_chars":128,"max_sink_workers_sync_per_process":1,"max_sink_loop_threads_per_process":1,"max_concurrent_async_callbacks":1,"max_collectors_per_process":16,"drain_budget_seconds":0.25,"max_drain_budget_seconds":1.0,"max_sink_attempts":2,"counter_max":9223372036854775807},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-025","name":"Unrecognized timing scope","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAOperationRecord","payload":{"schema_version":"rca-operation/1.0","operation_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","parent_operation_id":{"value":null,"reason":"not_applicable"},"operation":"score.compute","route":"ENGINE_COMPUTE","attempt_number":{"value":null,"reason":"not_applicable"},"provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_applicable"},"native_attempt_id":{"value":null,"reason":"not_applicable"}},"started_utc":"2026-12-16T00:00:00Z","ended_utc":"2026-12-16T00:00:00Z","start_monotonic_ns":100,"end_monotonic_ns":160,"elapsed_ns":60,"timing_scope":"all-business-time","status":"SUCCESS","business_reason":{"value":null,"reason":"not_available"},"provider_id":{"value":null,"reason":"not_available"},"request_index":{"value":null,"reason":"not_available"},"page_index":{"value":null,"reason":"not_available"},"network_send_started":{"value":null,"reason":"not_available"},"reported_failure_count":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-026","name":"Route exists but not for score operation","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAOperationRecord","payload":{"schema_version":"rca-operation/1.0","operation_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","parent_operation_id":{"value":null,"reason":"not_applicable"},"operation":"score.compute","route":"COLLECTOR_ONLY","attempt_number":{"value":null,"reason":"not_applicable"},"provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_applicable"},"native_attempt_id":{"value":null,"reason":"not_applicable"}},"started_utc":"2026-12-16T00:00:00Z","ended_utc":"2026-12-16T00:00:00Z","start_monotonic_ns":100,"end_monotonic_ns":160,"elapsed_ns":60,"timing_scope":"exclusive-call","status":"SUCCESS","business_reason":{"value":null,"reason":"not_available"},"provider_id":{"value":null,"reason":"not_available"},"request_index":{"value":null,"reason":"not_available"},"page_index":{"value":null,"reason":"not_available"},"network_send_started":{"value":null,"reason":"not_available"},"reported_failure_count":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-027","name":"Available attempt ordinal zero","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAOperationRecord","payload":{"schema_version":"rca-operation/1.0","operation_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","parent_operation_id":{"value":null,"reason":"not_applicable"},"operation":"score.compute","route":"ENGINE_COMPUTE","attempt_number":{"value":0,"reason":null},"provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_applicable"},"native_attempt_id":{"value":null,"reason":"not_applicable"}},"started_utc":"2026-12-16T00:00:00Z","ended_utc":"2026-12-16T00:00:00Z","start_monotonic_ns":100,"end_monotonic_ns":160,"elapsed_ns":60,"timing_scope":"exclusive-call","status":"SUCCESS","business_reason":{"value":null,"reason":"not_available"},"provider_id":{"value":null,"reason":"not_available"},"request_index":{"value":null,"reason":"not_available"},"page_index":{"value":null,"reason":"not_available"},"network_send_started":{"value":null,"reason":"not_available"},"reported_failure_count":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-028","name":"Noncanonical offset-aware timestamp","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAOperationRecord","payload":{"schema_version":"rca-operation/1.0","operation_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","parent_operation_id":{"value":null,"reason":"not_applicable"},"operation":"score.compute","route":"ENGINE_COMPUTE","attempt_number":{"value":null,"reason":"not_applicable"},"provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_applicable"},"native_attempt_id":{"value":null,"reason":"not_applicable"}},"started_utc":"2026-12-16T05:30:00+05:30","ended_utc":"2026-12-16T00:00:00Z","start_monotonic_ns":100,"end_monotonic_ns":160,"elapsed_ns":60,"timing_scope":"exclusive-call","status":"SUCCESS","business_reason":{"value":null,"reason":"not_available"},"provider_id":{"value":null,"reason":"not_available"},"request_index":{"value":null,"reason":"not_available"},"page_index":{"value":null,"reason":"not_available"},"network_send_started":{"value":null,"reason":"not_available"},"reported_failure_count":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-029","name":"Boolean duration","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAOperationRecord","payload":{"schema_version":"rca-operation/1.0","operation_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","parent_operation_id":{"value":null,"reason":"not_applicable"},"operation":"score.compute","route":"ENGINE_COMPUTE","attempt_number":{"value":null,"reason":"not_applicable"},"provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_applicable"},"native_attempt_id":{"value":null,"reason":"not_applicable"}},"started_utc":"2026-12-16T00:00:00Z","ended_utc":"2026-12-16T00:00:00Z","start_monotonic_ns":100,"end_monotonic_ns":160,"elapsed_ns":true,"timing_scope":"exclusive-call","status":"SUCCESS","business_reason":{"value":null,"reason":"not_available"},"provider_id":{"value":null,"reason":"not_available"},"request_index":{"value":null,"reason":"not_available"},"page_index":{"value":null,"reason":"not_available"},"network_send_started":{"value":null,"reason":"not_available"},"reported_failure_count":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-030","name":"Failure type outside fixed catalogue","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAFailureRecord","payload":{"schema_version":"rca-failure/1.0","operation_id":"11111111-1111-4111-8111-111111111111","failure_code":"SCORING_FAILURE","failure_type":"UserSecretException","message":"RCA operation failed","provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_available"},"native_attempt_id":{"value":null,"reason":"not_available"}},"recoverability":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-031","name":"Arbitrary failure message","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAFailureRecord","payload":{"schema_version":"rca-failure/1.0","operation_id":"11111111-1111-4111-8111-111111111111","failure_code":"SCORING_FAILURE","failure_type":"Exception","message":"password=do-not-log","provenance":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":null,"reason":"not_available"},"native_attempt_id":{"value":null,"reason":"not_available"}},"recoverability":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-032","name":"No PID0 sentinel","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAResourceOwnershipRecord","payload":{"schema_version":"rca-resource/1.0","resource_id":"11111111-1111-4111-8111-111111111111","resource_kind":"sync_sink_thread","owner_id":"11111111-1111-4111-8111-111111111111","operation_id":{"value":null,"reason":"not_applicable"},"child_id":{"value":null,"reason":"not_applicable"},"launched_pid":{"value":0,"reason":null},"worker_pid":{"value":null,"reason":"not_applicable"},"created_at":"2026-12-16T00:00:00Z","cleanup_attempt_count":1,"stop_attempted":true,"completion":"COMPLETED","availability_reason":null},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-033","name":"Counter above saturating bound","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverSnapshot","payload":{"schema_version":"rca-observer-snapshot/1.0","collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","operations":[],"failures":[],"resources":[],"active_operations":[],"admitted_counts":{"input.validate_delivery":0,"input.validate_handoff":0,"input.revalidate_computation":0,"context.admission":0,"context.assembly":0,"context.topology_read":0,"provider.metrics_read":0,"provider.evidence_read":0,"provider.metric_attempt":0,"provider.evidence_attempt":0,"candidate.generate":0,"score.compute":9223372036854775808,"ranking.decide":0,"explanation.build":0,"explanation.validate":0,"result.bind":0,"lifecycle.execute_delivery_lifecycle":0,"lifecycle.execute_reanalysis_lifecycle":0,"lifecycle.resume_request_lifecycle":0,"persistence.transaction":0,"persistence.claim_rca_request":0,"persistence.bind_request_context":0,"persistence.register_or_link_analysis":0,"persistence.commit_analysis_result":0,"persistence.record_recoverable_attempt_failure":0,"read.transaction":0,"read.read_current_incident_rca":0,"read.read_incident_revision_rca":0,"read.read_analysis":0,"read.list_incident_rca_history":0,"read.read_analysis_evidence_page":0,"read.export_current_phase6_handoff":0,"read.export_phase6_handoff_for_analysis":0,"projection.project_persisted_analysis_to_read_view":0,"projection.project_evidence_page":0,"projection.project_history_item":0,"projection.phase6":0,"runtime.delivery":0,"runtime.offset_commit_attempt":0,"runtime.close":0,"evaluation.trial":0,"evaluation.worker_attempt":0,"evaluation.reduce":0,"evaluation.verify":0,"runtime.transaction":0},"local_drop_counts":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"delivery_counts":{"sync":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}},"async":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}}},"retained_bytes":0,"cardinality_status":"COMPLETE","loss_reason":[],"counter_overflow":false,"closed":true},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-034","name":"Boolean local drop counter","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverSnapshot","payload":{"schema_version":"rca-observer-snapshot/1.0","collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","operations":[],"failures":[],"resources":[],"active_operations":[],"admitted_counts":{"input.validate_delivery":0,"input.validate_handoff":0,"input.revalidate_computation":0,"context.admission":0,"context.assembly":0,"context.topology_read":0,"provider.metrics_read":0,"provider.evidence_read":0,"provider.metric_attempt":0,"provider.evidence_attempt":0,"candidate.generate":0,"score.compute":0,"ranking.decide":0,"explanation.build":0,"explanation.validate":0,"result.bind":0,"lifecycle.execute_delivery_lifecycle":0,"lifecycle.execute_reanalysis_lifecycle":0,"lifecycle.resume_request_lifecycle":0,"persistence.transaction":0,"persistence.claim_rca_request":0,"persistence.bind_request_context":0,"persistence.register_or_link_analysis":0,"persistence.commit_analysis_result":0,"persistence.record_recoverable_attempt_failure":0,"read.transaction":0,"read.read_current_incident_rca":0,"read.read_incident_revision_rca":0,"read.read_analysis":0,"read.list_incident_rca_history":0,"read.read_analysis_evidence_page":0,"read.export_current_phase6_handoff":0,"read.export_phase6_handoff_for_analysis":0,"projection.project_persisted_analysis_to_read_view":0,"projection.project_evidence_page":0,"projection.project_history_item":0,"projection.phase6":0,"runtime.delivery":0,"runtime.offset_commit_attempt":0,"runtime.close":0,"evaluation.trial":0,"evaluation.worker_attempt":0,"evaluation.reduce":0,"evaluation.verify":0,"runtime.transaction":0},"local_drop_counts":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":true,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"delivery_counts":{"sync":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}},"async":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}}},"retained_bytes":0,"cardinality_status":"COMPLETE","loss_reason":[],"counter_overflow":false,"closed":true},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-035","name":"Unbounded dynamic counter key","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverSnapshot","payload":{"schema_version":"rca-observer-snapshot/1.0","collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","operations":[],"failures":[],"resources":[],"active_operations":[],"admitted_counts":{"input.validate_delivery":0,"input.validate_handoff":0,"input.revalidate_computation":0,"context.admission":0,"context.assembly":0,"context.topology_read":0,"provider.metrics_read":0,"provider.evidence_read":0,"provider.metric_attempt":0,"provider.evidence_attempt":0,"candidate.generate":0,"score.compute":0,"ranking.decide":0,"explanation.build":0,"explanation.validate":0,"result.bind":0,"lifecycle.execute_delivery_lifecycle":0,"lifecycle.execute_reanalysis_lifecycle":0,"lifecycle.resume_request_lifecycle":0,"persistence.transaction":0,"persistence.claim_rca_request":0,"persistence.bind_request_context":0,"persistence.register_or_link_analysis":0,"persistence.commit_analysis_result":0,"persistence.record_recoverable_attempt_failure":0,"read.transaction":0,"read.read_current_incident_rca":0,"read.read_incident_revision_rca":0,"read.read_analysis":0,"read.list_incident_rca_history":0,"read.read_analysis_evidence_page":0,"read.export_current_phase6_handoff":0,"read.export_phase6_handoff_for_analysis":0,"projection.project_persisted_analysis_to_read_view":0,"projection.project_evidence_page":0,"projection.project_history_item":0,"projection.phase6":0,"runtime.delivery":0,"runtime.offset_commit_attempt":0,"runtime.close":0,"evaluation.trial":0,"evaluation.worker_attempt":0,"evaluation.reduce":0,"evaluation.verify":0,"runtime.transaction":0,"arbitrary_operation":0},"local_drop_counts":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"delivery_counts":{"sync":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}},"async":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}}},"retained_bytes":0,"cardinality_status":"COMPLETE","loss_reason":[],"counter_overflow":false,"closed":true},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-036","name":"Nested delivery-counter extra key","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObserverSnapshot","payload":{"schema_version":"rca-observer-snapshot/1.0","collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","operations":[],"failures":[],"resources":[],"active_operations":[],"admitted_counts":{"input.validate_delivery":0,"input.validate_handoff":0,"input.revalidate_computation":0,"context.admission":0,"context.assembly":0,"context.topology_read":0,"provider.metrics_read":0,"provider.evidence_read":0,"provider.metric_attempt":0,"provider.evidence_attempt":0,"candidate.generate":0,"score.compute":0,"ranking.decide":0,"explanation.build":0,"explanation.validate":0,"result.bind":0,"lifecycle.execute_delivery_lifecycle":0,"lifecycle.execute_reanalysis_lifecycle":0,"lifecycle.resume_request_lifecycle":0,"persistence.transaction":0,"persistence.claim_rca_request":0,"persistence.bind_request_context":0,"persistence.register_or_link_analysis":0,"persistence.commit_analysis_result":0,"persistence.record_recoverable_attempt_failure":0,"read.transaction":0,"read.read_current_incident_rca":0,"read.read_incident_revision_rca":0,"read.read_analysis":0,"read.list_incident_rca_history":0,"read.read_analysis_evidence_page":0,"read.export_current_phase6_handoff":0,"read.export_phase6_handoff_for_analysis":0,"projection.project_persisted_analysis_to_read_view":0,"projection.project_evidence_page":0,"projection.project_history_item":0,"projection.phase6":0,"runtime.delivery":0,"runtime.offset_commit_attempt":0,"runtime.close":0,"evaluation.trial":0,"evaluation.worker_attempt":0,"evaluation.reduce":0,"evaluation.verify":0,"runtime.transaction":0},"local_drop_counts":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"delivery_counts":{"sync":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"},"freeform":{"value":0,"reason":null}},"async":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}}},"retained_bytes":0,"cardinality_status":"COMPLETE","loss_reason":[],"counter_overflow":false,"closed":true},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-037","name":"Required concrete code pin absent","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAReproducibilityLedger","payload":{"schema_version":"rca-reproducibility/1.0","comparison_id":"11111111-1111-4111-8111-111111111111","comparison_mode":"RETAINED_CHECKPOINT","input_pins":{"left":{"tenant_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"environment":{"value":"fixture","reason":null},"incident_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"incident_revision":{"value":1,"reason":null},"incident_revision_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"handoff_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"input_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"runtime_package_manifest_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"tenant_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"environment":{"value":"fixture","reason":null},"incident_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"incident_revision":{"value":1,"reason":null},"incident_revision_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"handoff_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"input_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"runtime_package_manifest_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"context_pins":{"left":{"context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"admitted_context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"topology_version":{"value":"fixture","reason":null}},"right":{"context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"admitted_context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"topology_version":{"value":"fixture","reason":null}}},"config_pins":{"left":{"policy_version":{"value":"fixture","reason":null},"policy_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"algorithm_version":{"value":"fixture","reason":null}},"right":{"policy_version":{"value":"fixture","reason":null},"policy_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"algorithm_version":{"value":"fixture","reason":null}}},"code_pins":{"left":{"code_revision":{"value":"1111111111111111111111111111111111111111","reason":null}},"right":{"code_revision":{"value":"1111111111111111111111111111111111111111","reason":null},"executed_source_bundle_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"dependency_pins":{"left":{"python_version":{"value":"fixture","reason":null},"poetry_lock_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"python_version":{"value":"fixture","reason":null},"poetry_lock_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"semantic_output_pins":{"left":{"context_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"analysis_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"result_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"phase6_eligible":{"value":false,"reason":null},"phase6_payload_sha256":{"value":null,"reason":"not_applicable"},"phase6_fingerprint":{"value":null,"reason":"not_applicable"}},"right":{"context_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"analysis_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"result_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"phase6_eligible":{"value":false,"reason":null},"phase6_payload_sha256":{"value":null,"reason":"not_applicable"},"phase6_fingerprint":{"value":null,"reason":"not_applicable"}}},"volatile_observations":{"left":{"snapshot":{"value":{"artifact_key":"left_snapshot","artifact_sha256":"1111111111111111111111111111111111111111111111111111111111111111","artifact_bytes":1024,"collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","cardinality_status":"COMPLETE"},"reason":null},"assembly_diagnostic_sha256":{"value":null,"reason":"not_available"},"capture_started_utc":{"value":"2026-12-16T00:00:00Z","reason":null},"capture_ended_utc":{"value":"2026-12-16T00:00:01Z","reason":null},"measured_scope_ns":{"value":60,"reason":null},"source_receipt_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"snapshot":{"value":{"artifact_key":"right_snapshot","artifact_sha256":"1111111111111111111111111111111111111111111111111111111111111111","artifact_bytes":1024,"collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","cardinality_status":"COMPLETE"},"reason":null},"assembly_diagnostic_sha256":{"value":null,"reason":"not_available"},"capture_started_utc":{"value":"2026-12-16T00:00:00Z","reason":null},"capture_ended_utc":{"value":"2026-12-16T00:00:01Z","reason":null},"measured_scope_ns":{"value":60,"reason":null},"source_receipt_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"operation_cardinalities":{"left":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"right":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"expected_relation":"EQUAL","fixture_id":"C1-empty-structural-example","status":"MATCH"},"cleanup_summary":{"left":{"expected_started":{"value":0,"reason":null},"matched_owners":{"value":0,"reason":null},"completed":{"value":0,"reason":null},"pending":{"value":0,"reason":null},"status":"COMPLETE"},"right":{"expected_started":{"value":0,"reason":null},"matched_owners":{"value":0,"reason":null},"completed":{"value":0,"reason":null},"pending":{"value":0,"reason":null},"status":"COMPLETE"}},"comparison_status":"MATCH","unavailable_reason":"NONE"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-038","name":"Unbounded pin-map field","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAReproducibilityLedger","payload":{"schema_version":"rca-reproducibility/1.0","comparison_id":"11111111-1111-4111-8111-111111111111","comparison_mode":"RETAINED_CHECKPOINT","input_pins":{"left":{"tenant_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"environment":{"value":"fixture","reason":null},"incident_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"incident_revision":{"value":1,"reason":null},"incident_revision_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"handoff_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"input_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"runtime_package_manifest_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"tenant_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"environment":{"value":"fixture","reason":null},"incident_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"incident_revision":{"value":1,"reason":null},"incident_revision_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"handoff_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"input_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"runtime_package_manifest_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"unexpected":{"value":"value","reason":null}}},"context_pins":{"left":{"context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"admitted_context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"topology_version":{"value":"fixture","reason":null}},"right":{"context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"admitted_context_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"topology_id":{"value":"11111111-1111-4111-8111-111111111111","reason":null},"topology_version":{"value":"fixture","reason":null}}},"config_pins":{"left":{"policy_version":{"value":"fixture","reason":null},"policy_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"algorithm_version":{"value":"fixture","reason":null}},"right":{"policy_version":{"value":"fixture","reason":null},"policy_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"algorithm_version":{"value":"fixture","reason":null}}},"code_pins":{"left":{"code_revision":{"value":"1111111111111111111111111111111111111111","reason":null},"executed_source_bundle_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"code_revision":{"value":"1111111111111111111111111111111111111111","reason":null},"executed_source_bundle_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"dependency_pins":{"left":{"python_version":{"value":"fixture","reason":null},"poetry_lock_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"python_version":{"value":"fixture","reason":null},"poetry_lock_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"semantic_output_pins":{"left":{"context_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"analysis_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"result_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"phase6_eligible":{"value":false,"reason":null},"phase6_payload_sha256":{"value":null,"reason":"not_applicable"},"phase6_fingerprint":{"value":null,"reason":"not_applicable"}},"right":{"context_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"analysis_payload_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"result_fingerprint":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null},"phase6_eligible":{"value":false,"reason":null},"phase6_payload_sha256":{"value":null,"reason":"not_applicable"},"phase6_fingerprint":{"value":null,"reason":"not_applicable"}}},"volatile_observations":{"left":{"snapshot":{"value":{"artifact_key":"left_snapshot","artifact_sha256":"1111111111111111111111111111111111111111111111111111111111111111","artifact_bytes":1024,"collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","cardinality_status":"COMPLETE"},"reason":null},"assembly_diagnostic_sha256":{"value":null,"reason":"not_available"},"capture_started_utc":{"value":"2026-12-16T00:00:00Z","reason":null},"capture_ended_utc":{"value":"2026-12-16T00:00:01Z","reason":null},"measured_scope_ns":{"value":60,"reason":null},"source_receipt_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}},"right":{"snapshot":{"value":{"artifact_key":"right_snapshot","artifact_sha256":"1111111111111111111111111111111111111111111111111111111111111111","artifact_bytes":1024,"collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","cardinality_status":"COMPLETE"},"reason":null},"assembly_diagnostic_sha256":{"value":null,"reason":"not_available"},"capture_started_utc":{"value":"2026-12-16T00:00:00Z","reason":null},"capture_ended_utc":{"value":"2026-12-16T00:00:01Z","reason":null},"measured_scope_ns":{"value":60,"reason":null},"source_receipt_sha256":{"value":"1111111111111111111111111111111111111111111111111111111111111111","reason":null}}},"operation_cardinalities":{"left":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"right":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"expected_relation":"EQUAL","fixture_id":"C1-empty-structural-example","status":"MATCH"},"cleanup_summary":{"left":{"expected_started":{"value":0,"reason":null},"matched_owners":{"value":0,"reason":null},"completed":{"value":0,"reason":null},"pending":{"value":0,"reason":null},"status":"COMPLETE"},"right":{"expected_started":{"value":0,"reason":null},"matched_owners":{"value":0,"reason":null},"completed":{"value":0,"reason":null},"pending":{"value":0,"reason":null},"status":"COMPLETE"}},"comparison_status":"MATCH","unavailable_reason":"NONE"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-039","name":"Typed delivery and invocation reference shape","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObservationProvenance","payload":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":{"invocation_id":"11111111-1111-4111-8111-111111111111","coordinate":{"topic":"aegis.incidents","partition":0,"offset":0},"publication_event_id":"11111111-1111-4111-8111-111111111111","wire":{"key_sha256":"1111111111111111111111111111111111111111111111111111111111111111","value_sha256":"1111111111111111111111111111111111111111111111111111111111111111","headers_sha256":"1111111111111111111111111111111111111111111111111111111111111111","wire_sha256":"1111111111111111111111111111111111111111111111111111111111111111"}},"reason":null},"native_attempt_id":{"value":null,"reason":"not_available"}},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-040","name":"Negative delivery offset","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObservationProvenance","payload":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":{"invocation_id":"11111111-1111-4111-8111-111111111111","coordinate":{"topic":"aegis.incidents","partition":0,"offset":-1},"publication_event_id":"11111111-1111-4111-8111-111111111111","wire":{"key_sha256":"1111111111111111111111111111111111111111111111111111111111111111","value_sha256":"1111111111111111111111111111111111111111111111111111111111111111","headers_sha256":"1111111111111111111111111111111111111111111111111111111111111111","wire_sha256":"1111111111111111111111111111111111111111111111111111111111111111"}},"reason":null},"native_attempt_id":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-041","name":"Unknown nested wire field","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"RCAObservationProvenance","payload":{"tenant_id":{"value":null,"reason":"not_available"},"incident_id":{"value":null,"reason":"not_available"},"request_id":{"value":null,"reason":"not_available"},"analysis_id":{"value":null,"reason":"not_available"},"incident_revision_fingerprint":{"value":null,"reason":"not_available"},"handoff_fingerprint":{"value":null,"reason":"not_available"},"input_fingerprint":{"value":null,"reason":"not_available"},"context_fingerprint":{"value":null,"reason":"not_available"},"topology_fingerprint":{"value":null,"reason":"not_available"},"config_fingerprint":{"value":null,"reason":"not_available"},"executed_source_bundle_sha256":{"value":null,"reason":"not_available"},"environment":{"value":null,"reason":"not_available"},"config_version":{"value":null,"reason":"not_available"},"correlation_id":{"value":null,"reason":"not_available"},"run_id":{"value":null,"reason":"not_available"},"scenario_id":{"value":null,"reason":"not_available"},"incident_revision":{"value":null,"reason":"not_available"},"code_revision":{"value":null,"reason":"not_available"},"delivery_reference":{"value":{"invocation_id":"11111111-1111-4111-8111-111111111111","coordinate":{"topic":"aegis.incidents","partition":0,"offset":0},"publication_event_id":"11111111-1111-4111-8111-111111111111","wire":{"key_sha256":"1111111111111111111111111111111111111111111111111111111111111111","value_sha256":"1111111111111111111111111111111111111111111111111111111111111111","headers_sha256":"1111111111111111111111111111111111111111111111111111111111111111","wire_sha256":"1111111111111111111111111111111111111111111111111111111111111111","secret":"no"}},"reason":null},"native_attempt_id":{"value":null,"reason":"not_available"}},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-042","name":"Typed snapshot overflow result","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"SnapshotExportResult","payload":{"value":null,"reason":"dropped"},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-043","name":"Available snapshot export wrapper","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"SnapshotExportResult","payload":{"value":{"schema_version":"rca-observer-snapshot/1.0","collector_id":"11111111-1111-4111-8111-111111111111","process_local_clock_id":"11111111-1111-4111-8111-111111111111","operations":[],"failures":[],"resources":[],"active_operations":[],"admitted_counts":{"input.validate_delivery":0,"input.validate_handoff":0,"input.revalidate_computation":0,"context.admission":0,"context.assembly":0,"context.topology_read":0,"provider.metrics_read":0,"provider.evidence_read":0,"provider.metric_attempt":0,"provider.evidence_attempt":0,"candidate.generate":0,"score.compute":0,"ranking.decide":0,"explanation.build":0,"explanation.validate":0,"result.bind":0,"lifecycle.execute_delivery_lifecycle":0,"lifecycle.execute_reanalysis_lifecycle":0,"lifecycle.resume_request_lifecycle":0,"persistence.transaction":0,"persistence.claim_rca_request":0,"persistence.bind_request_context":0,"persistence.register_or_link_analysis":0,"persistence.commit_analysis_result":0,"persistence.record_recoverable_attempt_failure":0,"read.transaction":0,"read.read_current_incident_rca":0,"read.read_incident_revision_rca":0,"read.read_analysis":0,"read.list_incident_rca_history":0,"read.read_analysis_evidence_page":0,"read.export_current_phase6_handoff":0,"read.export_phase6_handoff_for_analysis":0,"projection.project_persisted_analysis_to_read_view":0,"projection.project_evidence_page":0,"projection.project_history_item":0,"projection.phase6":0,"runtime.delivery":0,"runtime.offset_commit_attempt":0,"runtime.close":0,"evaluation.trial":0,"evaluation.worker_attempt":0,"evaluation.reduce":0,"evaluation.verify":0,"runtime.transaction":0},"local_drop_counts":{"input.validate_delivery":{"value":0,"reason":null},"input.validate_handoff":{"value":0,"reason":null},"input.revalidate_computation":{"value":0,"reason":null},"context.admission":{"value":0,"reason":null},"context.assembly":{"value":0,"reason":null},"context.topology_read":{"value":0,"reason":null},"provider.metrics_read":{"value":0,"reason":null},"provider.evidence_read":{"value":0,"reason":null},"provider.metric_attempt":{"value":0,"reason":null},"provider.evidence_attempt":{"value":0,"reason":null},"candidate.generate":{"value":0,"reason":null},"score.compute":{"value":0,"reason":null},"ranking.decide":{"value":0,"reason":null},"explanation.build":{"value":0,"reason":null},"explanation.validate":{"value":0,"reason":null},"result.bind":{"value":0,"reason":null},"lifecycle.execute_delivery_lifecycle":{"value":0,"reason":null},"lifecycle.execute_reanalysis_lifecycle":{"value":0,"reason":null},"lifecycle.resume_request_lifecycle":{"value":0,"reason":null},"persistence.transaction":{"value":0,"reason":null},"persistence.claim_rca_request":{"value":0,"reason":null},"persistence.bind_request_context":{"value":0,"reason":null},"persistence.register_or_link_analysis":{"value":0,"reason":null},"persistence.commit_analysis_result":{"value":0,"reason":null},"persistence.record_recoverable_attempt_failure":{"value":0,"reason":null},"read.transaction":{"value":0,"reason":null},"read.read_current_incident_rca":{"value":0,"reason":null},"read.read_incident_revision_rca":{"value":0,"reason":null},"read.read_analysis":{"value":0,"reason":null},"read.list_incident_rca_history":{"value":0,"reason":null},"read.read_analysis_evidence_page":{"value":0,"reason":null},"read.export_current_phase6_handoff":{"value":0,"reason":null},"read.export_phase6_handoff_for_analysis":{"value":0,"reason":null},"projection.project_persisted_analysis_to_read_view":{"value":0,"reason":null},"projection.project_evidence_page":{"value":0,"reason":null},"projection.project_history_item":{"value":0,"reason":null},"projection.phase6":{"value":0,"reason":null},"runtime.delivery":{"value":0,"reason":null},"runtime.offset_commit_attempt":{"value":0,"reason":null},"runtime.close":{"value":0,"reason":null},"evaluation.trial":{"value":0,"reason":null},"evaluation.worker_attempt":{"value":0,"reason":null},"evaluation.reduce":{"value":0,"reason":null},"evaluation.verify":{"value":0,"reason":null},"runtime.transaction":{"value":0,"reason":null}},"delivery_counts":{"sync":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}},"async":{"enqueued":{"value":null,"reason":"not_applicable"},"succeeded":{"value":null,"reason":"not_applicable"},"failed":{"value":null,"reason":"not_applicable"},"timed_out":{"value":null,"reason":"not_applicable"},"dropped":{"value":null,"reason":"not_applicable"},"pending":{"value":null,"reason":"not_applicable"}}},"retained_bytes":0,"cardinality_status":"COMPLETE","loss_reason":[],"counter_overflow":false,"closed":true},"reason":null},"expected_valid":true,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-044","name":"No invented overflow fields","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"SnapshotExportResult","payload":{"value":null,"reason":"dropped","status":"INCOMPLETE"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"},{"id":"C513R1-045","name":"Wrong snapshot-export unavailable reason","kind":"DECLARATIVE_SCHEMA_PROBE","schema":"SnapshotExportResult","payload":{"value":null,"reason":"not_authenticated"},"expected_valid":false,"production_test_status":"NOT_EXECUTED_C1_NOT_STARTED"}],"strict_raw_cases":[{"id":"RAW01","raw_text":"{\\"value\\":0,\\"value\\":1,\\"reason\\":null}","expected":"REJECT_DUPLICATE_KEY"},{"id":"RAW02","raw_text":"{\\"outer\\":{\\"x\\":1,\\"x\\":2}}","expected":"REJECT_NESTED_DUPLICATE_KEY"},{"id":"RAW03","raw_text":"{\\"value\\":NaN,\\"reason\\":null}","expected":"REJECT_NONFINITE"},{"id":"RAW04","raw_text":"{\\"value\\":1e9999,\\"reason\\":null}","expected":"REJECT_OVERFLOW_NONFINITE"},{"id":"RAW05","raw_hex":"ff","expected":"REJECT_INVALID_UTF8"},{"id":"RAW06","raw_text":"{\\"value\\":0,\\"reason\\":null} trailing","expected":"REJECT_TRAILING_DATA"},{"id":"RAW07","raw_text":"{\\"value\\":\\"\\\\ud800\\",\\"reason\\":null}","expected":"REJECT_SURROGATE"}],"cross_rule_oracles":[{"id":"JOIN01","setup":"Swap native_attempt_id to a real attempt belonging to another request","rule_group":"identity_join","expected":"REJECT_OBSERVATION_JOIN; no business write/retry","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"JOIN02","setup":"Same Kafka coordinate replay: same semantic request/analysis, new observer invocation_id, no new native attempt allocated","rule_group":"identity_join","expected":"ACCEPT with native_attempt_id unavailable/not_applicable for no new attempt","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"JOIN03","setup":"Change delivered wire SHA while mirroring observer-only fields to agree","rule_group":"identity_join","expected":"REJECT against independent RuntimeDeliveryPin/source receipt","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO01","setup":"All authenticated pins and native outputs equal; exact independent counts and complete cleanup","rule_group":"reproduction","expected":"MATCH/NONE","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO02","setup":"Remove one actual source bundle pin by making it unavailable","rule_group":"reproduction","expected":"INCOMPLETE/MISSING_COMPARISON_PIN","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO03","setup":"Known different code revision/source bundle and resulting full input SHA differ","rule_group":"reproduction","expected":"INCOMPARABLE/DIFFERENT_CODE","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO04","setup":"Comparable pins but known different native result fingerprint","rule_group":"reproduction","expected":"MISMATCH/SEMANTIC_OUTPUT_DIFFERENT","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO05","setup":"Comparable equal outputs but cleanup has one matched unfinished worker","rule_group":"reproduction","expected":"INCOMPLETE/CLEANUP_INCOMPLETE","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO06","setup":"Both Phase6 ineligible with payload/fingerprint unavailable/not_applicable","rule_group":"reproduction","expected":"MATCH allowed when other complete conditions hold","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO07","setup":"Phase6 is eligible but hash unavailable; label MATCH supplied","rule_group":"reproduction","expected":"INCOMPLETE/MISSING_COMPARISON_PIN; supplied MATCH rejected","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO08","setup":"LIVE_REASSEMBLY: different elapsed_assembly_ns diagnostic hash, identical native context/result hashes","rule_group":"reproduction","expected":"MATCH when other pins/counters/cleanup complete","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"REPRO09","setup":"Snapshot artifact mirrors agree but referenced SHA/bytes disagree with authenticated capture","rule_group":"reproduction","expected":"REJECT_REFERENCE_JOIN; never MATCH","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"COUNT01","setup":"Retained score count is one but admitted_counts score is zero","rule_group":"snapshot_counters","expected":"REJECT_COUNTER_MIRROR","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"COUNT02","setup":"Known local record drop but cardinality COMPLETE supplied","rule_group":"snapshot_counters","expected":"REJECT_FALSE_COMPLETE","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"COUNT03","setup":"Disabled observer compared with enabled observer","rule_group":"snapshot_counters","expected":"DISABLED is not proof of zero native work; compare independent call journal separately","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"COUNT04","setup":"Sync sink failure with complete local records and exact delivery counters","rule_group":"snapshot_counters","expected":"Local COMPLETE allowed, explicit SINK_FAILED delivery loss retained","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"TIME01","setup":"clock100->160 but elapsed59 supplied","rule_group":"operation","expected":"REJECT_BAD_DURATION; 60 is exact","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"TIME02","setup":"Child points to itself or a different-clock parent","rule_group":"operation","expected":"REJECT_PARENT_JOIN","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"BYTES01","setup":"Operation+failure pair individually valid but next atomic pair exceeds selected retention/queue cap","rule_group":"snapshot_counters","expected":"DROP WHOLE PAIR; explicit loss; no orphan failure or changed business result","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"TYPE01","setup":"User exception has blocking/raising __str__, __repr__ or dynamic type-name accessor","rule_group":"failure","expected":"No formatter/accessor invoked; catalogue fallback only; original boundary object/cause preserved","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"},{"id":"BYTES02","setup":"Valid retained records remain owned, but canonical snapshot export wrapper+value exceeds selected max_ledger_bytes","rule_group":"snapshot_counters","expected":"Return exactly {\\"reason\\":\\"dropped\\",\\"value\\":null} (33 UTF-8 bytes); export is INCOMPLETE; retained records unchanged; a budget below256 rejects preflight","status":"FUTURE_C1_OR_LATER_IMPLEMENTATION_NOT_EXECUTED"}],"production_tests_executed":0,"c1_started":false}'
)
_CASES = _ORACLES["schema_cases"]
_EXAMPLES = {x["schema"]: x["payload"] for x in _CASES if x["expected_valid"]}
_OPS = tuple(_EXAMPLES["RCAObserverSnapshot"]["admitted_counts"])


def raw(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def model(name, payload=None):
    return oc.deserialize_observation_contract(
        raw(copy.deepcopy(_EXAMPLES[name] if payload is None else payload)),
        getattr(oc, name),
    )


def avail(value):
    return {"value": value, "reason": None}


def absent(reason="not_available"):
    return {"value": None, "reason": reason}


@pytest.mark.parametrize("case", _CASES, ids=lambda x: x["id"])
def test_frozen_schema_cases(case):
    target = getattr(oc, case["schema"])
    if case["expected_valid"]:
        value = oc.deserialize_observation_contract(raw(case["payload"]), target)
        encoded = oc.serialize_observation_contract(value)
        assert json.loads(encoded) == case["payload"]
        assert (
            oc.serialize_observation_contract(
                oc.deserialize_observation_contract(encoded, target)
            )
            == encoded
        )
    else:
        with pytest.raises(oc.ObservationContractError):
            oc.deserialize_observation_contract(raw(case["payload"]), target)


@pytest.mark.parametrize("case", _ORACLES["strict_raw_cases"], ids=lambda x: x["id"])
def test_frozen_strict_raw_rejections(case):
    payload = (
        bytes.fromhex(case["raw_hex"])
        if "raw_hex" in case
        else case["raw_text"].encode()
    )
    with pytest.raises(oc.ObservationContractError):
        oc.deserialize_observation_contract(payload, oc.FieldAvailability)


def _operation(status="SUCCESS"):
    data = copy.deepcopy(_EXAMPLES["RCAOperationRecord"])
    data.update(status=status)
    return data


def _snapshot(status="COMPLETE", operations=(), failures=(), resources=()):
    data = copy.deepcopy(_EXAMPLES["RCAObserverSnapshot"])
    data.update(
        operations=list(operations),
        failures=list(failures),
        resources=list(resources),
        cardinality_status=status,
    )
    for op in _OPS:
        data["admitted_counts"][op] = sum(x["operation"] == op for x in operations)
    data["retained_bytes"] = sum(
        len(raw(x)) for x in [*operations, *failures, *resources]
    )
    return data


@pytest.mark.parametrize("invalid", [True, 1.0, "1", -1, 2**63])
def test_counter_types_and_bounds(invalid):
    value = _snapshot()
    value["admitted_counts"]["score.compute"] = invalid
    with pytest.raises(oc.ObservationContractError):
        model("RCAObserverSnapshot", value)


@pytest.mark.parametrize("invalid", [True, 0, 1, float("inf"), float("nan"), -0.0])
def test_seconds_exact_finite_float(invalid):
    value = copy.deepcopy(_EXAMPLES["RCAObserverConfig"])
    value["drain_budget_seconds"] = invalid
    with pytest.raises((ValidationError, ValueError)):
        oc.RCAObserverConfig.model_validate(value)


@pytest.mark.parametrize(
    "key", ["max_record_bytes", "max_retained_bytes", "max_resource_record_bytes"]
)
def test_impossible_byte_budgets(key):
    value = copy.deepcopy(_EXAMPLES["RCAObserverConfig"])
    value["max_ledger_bytes"] = 256
    value[key] = 257
    with pytest.raises(oc.ObservationContractError):
        model("RCAObserverConfig", value)


def test_default_config_allocates_no_resources_and_is_detached():
    a = oc.default_observer_config()
    b = oc.default_observer_config()
    assert a == b and a is not b and a.enabled is False
    with pytest.raises(ValidationError):
        a.enabled = True


def test_models_and_operation_maps_are_detached_and_immutable():
    source = _snapshot()
    value = model("RCAObserverSnapshot", source)
    source["admitted_counts"]["score.compute"] = 10
    assert value.admitted_counts["score.compute"] == 0
    with pytest.raises(TypeError):
        value.admitted_counts["score.compute"] = 10
    with pytest.raises(TypeError):
        value.admitted_counts.update({"score.compute": 10})
    with pytest.raises(ValidationError):
        value.cardinality_status = "INCOMPLETE"
    assert value.operations == ()


@pytest.mark.parametrize(
    "name",
    [
        "RCAObserverConfig",
        "RCAOperationRecord",
        "RCAObserverSnapshot",
        "RCAReproducibilityLedger",
    ],
)
def test_model_construct_and_copy_revalidated(name):
    value = model(name)
    tampered = value.model_copy(update={"unexpected": "secret"})
    with pytest.raises(oc.ObservationContractError):
        oc.serialize_observation_contract(tampered)
    field = next(iter(type(value).model_fields))
    tampered = value.model_copy(update={field: object()})
    with pytest.raises(oc.ObservationContractError):
        oc.serialize_observation_contract(tampered)


def test_tampered_nested_fields_and_map_cannot_escape():
    value = model("RCAObserverSnapshot", _snapshot(operations=[_operation()]))
    object.__setattr__(value.operations[0], "elapsed_ns", 59)
    with pytest.raises(oc.ObservationContractError):
        oc.serialize_observation_contract(value)
    empty = model("RCAObserverSnapshot")
    dict.__setitem__(empty.admitted_counts, "arbitrary", 0)
    with pytest.raises(oc.ObservationContractError):
        oc.serialize_observation_contract(empty)


@pytest.mark.parametrize(
    "unsafe",
    [
        "password-value",
        "sk-" + "A" * 24,
        "0x" + "a" * 32,
        "Bearer",
        "api-key",
        "secret",
        "token",
    ],
)
def test_identifiers_cannot_masquerade_as_secrets(unsafe):
    value = copy.deepcopy(_EXAMPLES["RCAObservationProvenance"])
    value["run_id"] = avail(unsafe)
    with pytest.raises(oc.ObservationContractError):
        model("RCAObservationProvenance", value)


def test_no_exception_formatting_or_retention():
    class Hostile(Exception):
        def __str__(self):
            raise AssertionError("formatted")

        def __repr__(self):
            raise AssertionError("formatted")

    with pytest.raises(oc.ObservationContractError):
        oc.serialize_observation_contract(Hostile())
    bad = oc.FieldAvailability.model_construct(value=Hostile(), reason=None)
    with pytest.raises(oc.ObservationContractError):
        oc.serialize_observation_contract(bad)


@pytest.mark.parametrize(
    "field,value",
    [
        ("elapsed_ns", 59),
        ("end_monotonic_ns", 99),
        ("started_utc", "2026-02-30T00:00:00Z"),
        ("route", "METRIC_READER"),
        ("timing_scope", "inclusive"),
    ],
)
def test_operation_interval_scope_and_route_rejections(field, value):
    payload = _operation()
    payload[field] = value
    with pytest.raises(oc.ObservationContractError):
        model("RCAOperationRecord", payload)


def test_clock_duration_is_exact_and_not_wall_clock():
    payload = _operation()
    payload["ended_utc"] = "2026-12-16T01:00:00Z"
    value = model("RCAOperationRecord", payload)
    assert value.elapsed_ns == 60


def test_attempt_ordinal_only_on_actual_attempt_owner():
    payload = _operation()
    payload["attempt_number"] = avail(1)
    with pytest.raises(oc.ObservationContractError):
        model("RCAOperationRecord", payload)
    payload.update(
        operation="provider.metric_attempt",
        route="METRIC_BATCH_ATTEMPT",
        timing_scope="attempt",
    )
    assert model("RCAOperationRecord", payload).attempt_number.value == 1
    payload["attempt_number"] = absent("not_started")
    with pytest.raises(oc.ObservationContractError):
        model("RCAOperationRecord", payload)


def test_snapshot_counts_failure_links_and_exact_bytes():
    op = _operation("FAILURE")
    failure = copy.deepcopy(_EXAMPLES["RCAFailureRecord"])
    failure["provenance"] = copy.deepcopy(op["provenance"])
    payload = _snapshot(operations=[op], failures=[failure])
    assert model("RCAObserverSnapshot", payload).retained_bytes == len(raw(op)) + len(
        raw(failure)
    )
    for mutate in (
        lambda d: d.update(failures=[]),
        lambda d: d["admitted_counts"].update({"score.compute": 0}),
        lambda d: d.update(retained_bytes=1),
        lambda d: d["failures"][0].update(message="RCA operation timed out"),
    ):
        bad = copy.deepcopy(payload)
        mutate(bad)
        with pytest.raises(oc.ObservationContractError):
            model("RCAObserverSnapshot", bad)


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate",
        "cross_clock",
        "parent_self",
        "parent_missing",
        "false_complete",
        "overflow",
        "bad_order",
    ],
)
def test_snapshot_mutations(mutation):
    op = _operation()
    payload = _snapshot(operations=[op])
    if mutation == "duplicate":
        payload["operations"].append(copy.deepcopy(op))
    elif mutation == "cross_clock":
        payload["process_local_clock_id"] = "22222222-2222-4222-8222-222222222222"
    elif mutation == "parent_self":
        payload["operations"][0]["parent_operation_id"] = avail(op["operation_id"])
    elif mutation == "parent_missing":
        payload["operations"][0]["parent_operation_id"] = avail(
            "22222222-2222-4222-8222-222222222222"
        )
    elif mutation == "false_complete":
        payload["local_drop_counts"]["score.compute"] = avail(1)
    elif mutation == "overflow":
        payload["counter_overflow"] = True
    else:
        payload["loss_reason"] = ["SINK_TIMEOUT", "SINK_FAILED"]
    with pytest.raises(oc.ObservationContractError):
        model("RCAObserverSnapshot", payload)


def test_disabled_snapshot_is_not_zero_work_completeness():
    payload = _snapshot("DISABLED")
    payload["loss_reason"] = ["DISABLED"]
    payload["local_drop_counts"] = {k: absent("not_applicable") for k in _OPS}
    disabled = model("RCAObserverSnapshot", payload)
    assert disabled.cardinality_status == "DISABLED"
    payload["cardinality_status"] = "COMPLETE"
    with pytest.raises(oc.ObservationContractError):
        model("RCAObserverSnapshot", payload)


def test_sink_loss_kept_separate_from_local_completeness():
    payload = _snapshot(operations=[_operation()])
    payload["loss_reason"] = ["SINK_FAILED"]
    payload["delivery_counts"]["sync"] = {
        k: avail(v)
        for k, v in dict(
            enqueued=1, succeeded=0, failed=1, timed_out=0, dropped=0, pending=0
        ).items()
    }
    assert model("RCAObserverSnapshot", payload).cardinality_status == "COMPLETE"
    payload["delivery_counts"]["sync"]["enqueued"] = avail(2)
    with pytest.raises(oc.ObservationContractError):
        model("RCAObserverSnapshot", payload)


def test_typed_snapshot_overflow_does_not_prune_source():
    value = model("RCAObserverSnapshot", _snapshot(operations=[_operation()]))
    before = oc.serialize_observation_contract(value)
    cfg = oc.default_observer_config().model_copy(
        update={
            "max_record_bytes": 256,
            "max_retained_bytes": 256,
            "max_resource_record_bytes": 256,
            "max_ledger_bytes": 256,
        }
    )
    result = oc.export_observation_snapshot(value, config=cfg)
    assert (
        oc.serialize_observation_contract(result, config=cfg)
        == b'{"reason":"dropped","value":null}'
    )
    assert len(oc.serialize_observation_contract(result, config=cfg)) == 33
    assert oc.serialize_observation_contract(value) == before


def test_available_snapshot_export_and_raw_caps():
    value = model("RCAObserverSnapshot")
    result = oc.export_observation_snapshot(value)
    assert result.value == value
    with pytest.raises(oc.ObservationLimitError):
        oc.deserialize_observation_contract(b" " * 8193, oc.FieldAvailability)
    with pytest.raises(oc.ObservationLimitError):
        oc.deserialize_observation_contract(
            b" " * (4 * 1024 * 1024 + 1), oc.RCAObserverSnapshot
        )
    cfg = oc.default_observer_config().model_copy(
        update={"max_correlation_id_chars": 1}
    )
    data = copy.deepcopy(_EXAMPLES["RCAObservationProvenance"])
    data["correlation_id"] = avail("abc")
    with pytest.raises(oc.ObservationLimitError):
        oc.serialize_observation_contract(
            model("RCAObservationProvenance", data), config=cfg
        )


@pytest.mark.parametrize("field", ["launched_pid", "worker_pid"])
def test_process_ids_never_zero_sentinels(field):
    data = copy.deepcopy(_EXAMPLES["RCAResourceOwnershipRecord"])
    data[field] = avail(0)
    with pytest.raises(oc.ObservationContractError):
        model("RCAResourceOwnershipRecord", data)


def test_resource_ownership_and_cleanup_completeness():
    data = copy.deepcopy(_EXAMPLES["RCAResourceOwnershipRecord"])
    data.update(
        resource_kind="business_worker",
        child_id=avail("child-a"),
        launched_pid=avail(123),
    )
    assert model("RCAResourceOwnershipRecord", data).completion == "COMPLETED"
    data["launched_pid"] = absent()
    with pytest.raises(oc.ObservationContractError):
        model("RCAResourceOwnershipRecord", data)
    summary = oc.CleanupSummary(
        expected_started=oc.FieldAvailability(value=1, reason=None),
        matched_owners=oc.FieldAvailability(value=1, reason=None),
        completed=oc.FieldAvailability(value=0, reason=None),
        pending=oc.FieldAvailability(value=1, reason=None),
        status="INCOMPLETE",
    )
    assert summary.pending.value == 1
    with pytest.raises(oc.ObservationContractError):
        oc.serialize_observation_contract(
            summary.model_copy(update={"status": "COMPLETE"})
        )


def _ledger():
    return copy.deepcopy(_EXAMPLES["RCAReproducibilityLedger"])


@pytest.mark.parametrize(
    "change,status,reason",
    [
        ("code", "INCOMPARABLE", "DIFFERENT_CODE"),
        ("missing", "INCOMPLETE", "MISSING_COMPARISON_PIN"),
        ("output", "MISMATCH", "SEMANTIC_OUTPUT_DIFFERENT"),
        ("cleanup", "INCOMPLETE", "CLEANUP_INCOMPLETE"),
        ("eligible", "INCOMPLETE", "MISSING_COMPARISON_PIN"),
        ("diagnostic", "MATCH", "NONE"),
    ],
)
def test_reproduction_precedence(change, status, reason):
    d = _ledger()
    if change == "code":
        d["code_pins"]["right"]["code_revision"] = avail("2" * 40)
    elif change == "missing":
        d["code_pins"]["left"]["executed_source_bundle_sha256"] = absent()
    elif change == "output":
        d["semantic_output_pins"]["right"]["result_fingerprint"] = avail("2" * 64)
    elif change == "cleanup":
        d["cleanup_summary"]["right"].update(
            expected_started=avail(1),
            matched_owners=avail(1),
            pending=avail(1),
            status="INCOMPLETE",
        )
    elif change == "eligible":
        for side in ("left", "right"):
            d["semantic_output_pins"][side]["phase6_eligible"] = avail(True)
    else:
        d["volatile_observations"]["right"]["assembly_diagnostic_sha256"] = avail(
            "2" * 64
        )
    d.update(comparison_status=status, unavailable_reason=reason)
    assert model("RCAReproducibilityLedger", d).comparison_status == status
    if status != "MATCH":
        d.update(comparison_status="MATCH", unavailable_reason="NONE")
        with pytest.raises(oc.ObservationContractError):
            model("RCAReproducibilityLedger", d)


def test_plain_projection_roundtrip_never_authenticates_artifact_mirrors():
    value = model("RCAReproducibilityLedger")
    # Structural MATCH is a claim; independent source bytes/pins remain mandatory.
    with pytest.raises(oc.ObservationContractError):
        oc.validate_reproducibility_bindings(
            value,
            expected_pins={},
            snapshot_references={},
            snapshot_bytes={},
            source_receipt_hashes={},
            native_call_counts={},
        )


def _bound_ledger(snapshot_payload=None):
    data = _ledger()
    snapshot = model("RCAObserverSnapshot", snapshot_payload)
    encoded = oc.serialize_observation_contract(snapshot)
    refs = {}
    for side in ("left", "right"):
        ref = dict(
            artifact_key=side + "_snapshot",
            artifact_sha256=hashlib.sha256(encoded).hexdigest(),
            artifact_bytes=len(encoded),
            collector_id=snapshot.collector_id,
            process_local_clock_id=snapshot.process_local_clock_id,
            cardinality_status="COMPLETE",
        )
        data["volatile_observations"][side]["snapshot"] = avail(ref)
        refs[side] = oc.SnapshotArtifactReference.model_validate(ref)
        data["operation_cardinalities"][side] = {
            k: avail(snapshot.admitted_counts[k]) for k in _OPS
        }
        n = len(snapshot.resources)
        data["cleanup_summary"][side] = dict(
            expected_started=avail(n),
            matched_owners=avail(n),
            completed=avail(n),
            pending=avail(0),
            status="COMPLETE",
        )
    value = model("RCAReproducibilityLedger", data)
    pins = {
        k: getattr(value, k)
        for k in (
            "input_pins",
            "context_pins",
            "config_pins",
            "code_pins",
            "dependency_pins",
            "semantic_output_pins",
        )
    }
    kwargs = dict(
        expected_pins=pins,
        snapshot_references=refs,
        snapshot_bytes={"left": encoded, "right": encoded},
        source_receipt_hashes={"left": "1" * 64, "right": "1" * 64},
        native_call_counts={
            "left": {k: 0 for k in _OPS},
            "right": {k: 0 for k in _OPS},
        },
    )
    kwargs["native_call_counts"] = {
        side: dict(snapshot.admitted_counts) for side in ("left", "right")
    }
    kwargs["expected_resources"] = {
        side: {row.resource_id: row for row in snapshot.resources}
        for side in ("left", "right")
    }
    kwargs["expected_cleanup"] = {
        side: getattr(value.cleanup_summary, side) for side in ("left", "right")
    }
    kwargs["expected_operation_provenance"] = {
        side: {row.operation_id: row.provenance for row in snapshot.operations}
        for side in ("left", "right")
    }
    return value, kwargs


def test_reproduction_binds_actual_source_artifact_bytes():
    value, kwargs = _bound_ledger()
    assert oc.validate_reproducibility_bindings(value, **kwargs) == value
    bad = copy.deepcopy(kwargs)
    bad["snapshot_bytes"]["right"] += b" "
    with pytest.raises(oc.ObservationContractError):
        oc.validate_reproducibility_bindings(value, **bad)
    # A forged pair of matching mirrors is still rejected by independent pins.
    changed = value.model_copy(
        update={
            "code_pins": value.code_pins.model_copy(
                update={
                    "left": value.code_pins.left.model_copy(
                        update={
                            "code_revision": oc.FieldAvailability(
                                value="2" * 40, reason=None
                            )
                        }
                    ),
                    "right": value.code_pins.right.model_copy(
                        update={
                            "code_revision": oc.FieldAvailability(
                                value="2" * 40, reason=None
                            )
                        }
                    ),
                }
            )
        }
    )
    with pytest.raises(oc.ObservationContractError):
        oc.validate_reproducibility_bindings(changed, **kwargs)


def test_native_attempt_and_delivery_join_are_not_operation_ordinals():
    source = copy.deepcopy(_EXAMPLES["RCAObservationProvenance"])
    source.update(
        native_attempt_id=avail("33333333-3333-4333-8333-333333333333"),
        request_id=avail("44444444-4444-4444-8444-444444444444"),
        analysis_id=avail("55555555-5555-4555-8555-555555555555"),
    )
    value = model("RCAObservationProvenance", source)
    attempt = {
        "attempt_id": value.native_attempt_id.value,
        "request_id": value.request_id.value,
        "analysis_id": value.analysis_id.value,
    }
    assert (
        oc.validate_provenance_bindings(
            value, expected_native=value, native_attempt=attempt
        )
        == value
    )
    attempt["request_id"] = "66666666-6666-4666-8666-666666666666"
    with pytest.raises(oc.ObservationContractError):
        oc.validate_provenance_bindings(
            value, expected_native=value, native_attempt=attempt
        )


def test_declared_variant_cannot_trust_a_match_label_without_oracle():
    data = _ledger()
    data["operation_cardinalities"]["expected_relation"] = "DECLARED_VARIANT"
    with pytest.raises(oc.ObservationContractError):
        model("RCAReproducibilityLedger", data)
    data["operation_cardinalities"]["status"] = "INCOMPLETE"
    data.update(
        comparison_status="INCOMPLETE", unavailable_reason="OBSERVATION_INCOMPLETE"
    )
    assert model("RCAReproducibilityLedger", data).comparison_status == "INCOMPLETE"


def test_counter_key_permutations_do_not_change_relation():
    left = {key: avail(index) for index, key in enumerate(_OPS)}
    right = dict(reversed(tuple(left.items())))
    value = oc.CardinalityComparison.model_validate(
        dict(
            left=left,
            right=right,
            expected_relation="EQUAL",
            fixture_id="ordering",
            status="MATCH",
        )
    )
    assert value.status == "MATCH"


def test_capture_utc_chronology_uses_instants_not_string_order():
    data = _ledger()
    data["volatile_observations"]["left"]["capture_started_utc"] = avail(
        "2026-12-16T00:00:00.1Z"
    )
    data["volatile_observations"]["left"]["capture_ended_utc"] = avail(
        "2026-12-16T00:00:00Z"
    )
    with pytest.raises(oc.ObservationContractError):
        model("RCAReproducibilityLedger", data)


def test_snapshot_wrapper_cannot_bypass_selected_inner_record_limit():
    snapshot = model("RCAObserverSnapshot", _snapshot(operations=[_operation()]))
    result = oc.SnapshotExportResult(value=snapshot, reason=None)
    config = oc.default_observer_config().model_copy(update={"max_record_bytes": 256})
    with pytest.raises(oc.ObservationLimitError):
        oc.serialize_observation_contract(result, config=config)
    assert oc.export_observation_snapshot(snapshot, config=config).reason == "dropped"


def test_proven_snapshot_operation_bindings_and_scope():
    value, kwargs = _bound_ledger(_snapshot(operations=[_operation()]))
    assert oc.validate_reproducibility_bindings(value, **kwargs) == value
    wrong = copy.deepcopy(kwargs)
    wrong["expected_operation_provenance"]["right"] = {}
    with pytest.raises(oc.ObservationContractError):
        oc.validate_reproducibility_bindings(value, **wrong)
    operation = _operation()
    operation["provenance"]["tenant_id"] = avail("22222222-2222-4222-8222-222222222222")
    foreign, foreign_kwargs = _bound_ledger(_snapshot(operations=[operation]))
    with pytest.raises(oc.ObservationContractError):
        oc.validate_reproducibility_bindings(foreign, **foreign_kwargs)


@pytest.mark.parametrize(
    "problem", ["missing", "foreign", "pid", "cleanup", "empty_authority"]
)
def test_native_resource_and_cleanup_bindings_reject_corruption(problem):
    resource = copy.deepcopy(_EXAMPLES["RCAResourceOwnershipRecord"])
    resource.update(
        resource_kind="business_worker",
        child_id=avail("worker-a"),
        launched_pid=avail(123),
    )
    value, kwargs = _bound_ledger(_snapshot(resources=[resource]))
    assert oc.validate_reproducibility_bindings(value, **kwargs) == value
    wrong = copy.deepcopy(kwargs)
    owner = next(iter(wrong["expected_resources"]["right"]))
    if problem == "missing":
        wrong["expected_resources"]["right"] = {}
    elif problem == "foreign":
        wrong["expected_resources"]["right"] = {
            "22222222-2222-4222-8222-222222222222": wrong["expected_resources"][
                "right"
            ][owner]
        }
    elif problem == "pid":
        wrong["expected_resources"]["right"][owner] = wrong["expected_resources"][
            "right"
        ][owner].model_copy(
            update={"launched_pid": oc.FieldAvailability(value=456, reason=None)}
        )
    elif problem == "cleanup":
        wrong["expected_cleanup"]["right"] = model(
            "RCAReproducibilityLedger"
        ).cleanup_summary.right
    else:
        del wrong["expected_resources"]
    with pytest.raises(oc.ObservationContractError):
        oc.validate_reproducibility_bindings(value, **wrong)


def test_disabled_observation_still_binds_independent_business_cleanup():
    resource = copy.deepcopy(_EXAMPLES["RCAResourceOwnershipRecord"])
    resource.update(
        resource_kind="business_worker",
        child_id=avail("worker-a"),
        launched_pid=avail(123),
    )
    value, kwargs = _bound_ledger(_snapshot(resources=[resource]))
    data = json.loads(oc.serialize_observation_contract(value))
    data["operation_cardinalities"]["expected_relation"] = "SINK_DISABLED_PAIR"
    data["volatile_observations"]["left"]["snapshot"] = absent("not_applicable")
    value = model("RCAReproducibilityLedger", data)
    assert oc.validate_reproducibility_bindings(value, **kwargs) == value


def test_parent_child_scope_mismatch_rejected_without_source_query():
    parent = _operation()
    child = _operation()
    child["operation_id"] = "22222222-2222-4222-8222-222222222222"
    child["parent_operation_id"] = avail(parent["operation_id"])
    parent["provenance"]["tenant_id"] = avail("33333333-3333-4333-8333-333333333333")
    child["provenance"]["tenant_id"] = avail("44444444-4444-4444-8444-444444444444")
    with pytest.raises(oc.ObservationContractError):
        model("RCAObserverSnapshot", _snapshot(operations=[parent, child]))


def test_declared_variant_uses_independent_predeclared_counts():
    data = _ledger()
    data["operation_cardinalities"]["expected_relation"] = "DECLARED_VARIANT"
    context = {
        "declared_cardinalities": {
            data["operation_cardinalities"]["fixture_id"]: {
                side: {k: 0 for k in _OPS} for side in ("left", "right")
            }
        }
    }
    value = oc.deserialize_observation_contract(
        raw(data), oc.RCAReproducibilityLedger, context=context
    )
    assert value.comparison_status == "MATCH"
    context["declared_cardinalities"][data["operation_cardinalities"]["fixture_id"]][
        "right"
    ]["score.compute"] = 1
    with pytest.raises(oc.ObservationContractError):
        oc.deserialize_observation_contract(
            raw(data), oc.RCAReproducibilityLedger, context=context
        )


def test_no_business_runtime_or_deferred_collector_module_is_imported():
    import ast
    import inspect

    source = ast.parse(inspect.getsource(oc))
    imported = []
    for node in ast.walk(source):
        if isinstance(node, ast.Import):
            imported.extend(x.name for x in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.append(node.module or "")
    assert not any(
        x.startswith(
            (
                "app.",
                "httpx",
                "asyncpg",
                "sqlalchemy",
                "neo4j",
                "aiokafka",
                "threading",
                "asyncio",
            )
        )
        for x in imported
    )


def test_deep_model_copies_detach_frozen_counter_maps():
    original = model("RCAObserverSnapshot", _snapshot(operations=[_operation()]))
    clone = original.model_copy(deep=True)
    assert clone == original and clone is not original
    assert clone.admitted_counts is not original.admitted_counts
    assert (
        clone.local_drop_counts["score.compute"]
        is not original.local_drop_counts["score.compute"]
    )
    assert clone.operations[0] is not original.operations[0]
    assert oc.serialize_observation_contract(
        clone
    ) == oc.serialize_observation_contract(original)


def test_active_operation_cannot_use_another_operation_route():
    data = dict(
        operation_id="11111111-1111-4111-8111-111111111111",
        parent_operation_id=absent("not_applicable"),
        operation="score.compute",
        route="METRIC_READER",
        start_monotonic_ns=0,
    )
    with pytest.raises(oc.ObservationContractError):
        oc.deserialize_observation_contract(raw(data), oc.ActiveOperation)


@pytest.mark.parametrize("mutation", ["phase6", "capture", "side"])
def test_incomparable_status_cannot_mask_invalid_cross_fields(mutation):
    data = _ledger()
    data["code_pins"]["right"]["code_revision"] = avail("2" * 40)
    data.update(comparison_status="INCOMPARABLE", unavailable_reason="DIFFERENT_CODE")
    if mutation == "phase6":
        data["semantic_output_pins"]["left"]["phase6_payload_sha256"] = avail("2" * 64)
    elif mutation == "capture":
        data["volatile_observations"]["left"]["capture_started_utc"] = avail(
            "2026-12-16T01:00:00Z"
        )
    else:
        data["volatile_observations"]["left"]["snapshot"]["value"]["artifact_key"] = (
            "right_snapshot"
        )
    with pytest.raises(oc.ObservationContractError):
        model("RCAReproducibilityLedger", data)
