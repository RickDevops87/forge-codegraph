from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from forge_codegraph.analyzers.buckets import Finding
from forge_codegraph.domain import (
    AuditCoverageEventRequest,
    AuditCoverageReferenceKind,
    Confidence,
    DerivationKind,
    EvidenceSource,
    JsonObject,
    Relationship,
    RelationshipFact,
    SecurityNodeCategory,
    ValidationStatus,
)

SCHEMA_VERSION = 11


def stable_id(prefix: str, *parts: object) -> str:
    material = "\x1f".join(str(part) for part in parts)
    return f"{prefix}_{hashlib.sha256(material.encode()).hexdigest()[:24]}"


def _allowed(values: type[Any]) -> str:
    return ",".join(f"'{member.value}'" for member in values)


def _execute_schema(db: sqlite3.Connection) -> None:
    statement = ""
    for line in SCHEMA.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            if statement.strip():
                db.execute(statement)
            statement = ""
    if statement.strip():
        raise RuntimeError("incomplete SQLite schema statement")


SCHEMA = f"""
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS schema_versions(
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  description TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS engagements(
  id TEXT PRIMARY KEY,
  target_path TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  metadata_json TEXT NOT NULL DEFAULT '{{}}'
);
CREATE TABLE IF NOT EXISTS repositories(
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  snapshot_id TEXT REFERENCES source_snapshots(id),
  path TEXT NOT NULL,
  remote TEXT,
  commit_hash TEXT,
  dirty INTEGER NOT NULL CHECK(dirty IN (0,1)),
  dirty_digest TEXT,
  observed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(engagement_id, snapshot_id)
);
CREATE TABLE IF NOT EXISTS source_snapshots(
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  source_kind TEXT NOT NULL CHECK(source_kind IN (
    'git','directory','archive','single-file','explorer-export','standard-json'
  )),
  origin TEXT NOT NULL,
  source_root TEXT NOT NULL,
  commit_hash TEXT,
  dirty_digest TEXT,
  remote TEXT,
  source_manifest_hash TEXT NOT NULL,
  scope_manifest_hash TEXT NOT NULL,
  compiler_artifact_hashes_json TEXT NOT NULL,
  codegraph_boundary_hashes_json TEXT NOT NULL,
  acquired_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshot_files(
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  file_path TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  in_scope INTEGER NOT NULL CHECK(in_scope IN (0,1)),
  PRIMARY KEY(snapshot_id, file_path)
);
CREATE TABLE IF NOT EXISTS scopes(
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  manifest_hash TEXT NOT NULL,
  paths_json TEXT NOT NULL,
  files_json TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{{}}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(snapshot_id, manifest_hash)
);
CREATE TABLE IF NOT EXISTS compilation_units(
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  artifact_path TEXT NOT NULL,
  artifact_hash TEXT NOT NULL,
  compiler_version TEXT NOT NULL,
  settings_json TEXT NOT NULL,
  remappings_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(snapshot_id, artifact_path, artifact_hash)
);
CREATE TABLE IF NOT EXISTS analysis_runs(
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL REFERENCES engagements(id),
  repository_id TEXT REFERENCES repositories(id),
  snapshot_id TEXT REFERENCES source_snapshots(id),
  scope_id TEXT REFERENCES scopes(id),
  run_kind TEXT NOT NULL CHECK(run_kind IN ('ingest','analyze')),
  target_path TEXT NOT NULL,
  commit_hash TEXT,
  dirty INTEGER NOT NULL CHECK(dirty IN (0,1)),
  codegraph_path TEXT,
  codegraph_schema TEXT,
  compiler_version TEXT,
  foundry_version TEXT,
  analyzer_version TEXT NOT NULL,
  artifact_hashes_json TEXT NOT NULL,
  started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  completed_at TEXT,
  status TEXT NOT NULL CHECK(status IN ('running','completed','failed','superseded')),
  error_summary TEXT,
  superseded_by_run_id TEXT REFERENCES analysis_runs(id)
);
CREATE TABLE IF NOT EXISTS codegraph_files(
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  file_path TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  language TEXT NOT NULL,
  node_count INTEGER NOT NULL,
  errors TEXT,
  UNIQUE(snapshot_id, file_path)
);
CREATE TABLE IF NOT EXISTS codegraph_nodes(
  id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT REFERENCES source_snapshots(id),
  codegraph_node_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  qualified_name TEXT NOT NULL,
  file_path TEXT NOT NULL,
  language TEXT NOT NULL,
  start_line INTEGER NOT NULL,
  end_line INTEGER NOT NULL,
  start_column INTEGER NOT NULL,
  end_column INTEGER NOT NULL,
  signature TEXT,
  provenance TEXT NOT NULL CHECK(provenance IN ({_allowed(EvidenceSource)})),
  UNIQUE(snapshot_id, codegraph_node_id)
);
CREATE TABLE IF NOT EXISTS codegraph_edges(
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  source_codegraph_id TEXT NOT NULL,
  target_codegraph_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  line INTEGER,
  column_no INTEGER,
  provenance TEXT,
  metadata TEXT,
  UNIQUE(snapshot_id, source_codegraph_id, target_codegraph_id, kind, line, column_no)
);
CREATE TABLE IF NOT EXISTS codegraph_unresolved(
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  from_node_id TEXT NOT NULL,
  reference_name TEXT NOT NULL,
  reference_kind TEXT NOT NULL,
  file_path TEXT NOT NULL,
  line INTEGER NOT NULL,
  column_no INTEGER NOT NULL,
  status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_nodes(
  id TEXT PRIMARY KEY,
  stable_key TEXT NOT NULL,
  category TEXT NOT NULL CHECK(category IN ({_allowed(SecurityNodeCategory)})),
  name TEXT NOT NULL,
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT REFERENCES source_snapshots(id),
  scope_id TEXT REFERENCES scopes(id),
  compilation_unit_id TEXT REFERENCES compilation_units(id),
  commit_hash TEXT,
  in_scope INTEGER NOT NULL DEFAULT 1 CHECK(in_scope IN (0,1)),
  codegraph_node_id TEXT,
  file_path TEXT,
  line INTEGER,
  column_no INTEGER,
  metadata_json TEXT NOT NULL DEFAULT '{{}}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(snapshot_id, scope_id, stable_key)
);
CREATE TABLE IF NOT EXISTS security_edges(
  id TEXT PRIMARY KEY,
  source_node_id TEXT NOT NULL REFERENCES security_nodes(id),
  target_node_id TEXT REFERENCES security_nodes(id),
  relationship TEXT NOT NULL CHECK(relationship IN ({_allowed(Relationship)})),
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT REFERENCES source_snapshots(id),
  scope_id TEXT REFERENCES scopes(id),
  compilation_unit_id TEXT REFERENCES compilation_units(id),
  commit_hash TEXT,
  in_scope INTEGER NOT NULL DEFAULT 1 CHECK(in_scope IN (0,1)),
  file_path TEXT NOT NULL,
  line INTEGER,
  column_no INTEGER,
  evidence_source TEXT NOT NULL CHECK(evidence_source IN ({_allowed(EvidenceSource)})),
  confidence TEXT NOT NULL CHECK(confidence IN ({_allowed(Confidence)})),
  validation_status TEXT NOT NULL CHECK(validation_status IN ({_allowed(ValidationStatus)})),
  derivation_kind TEXT NOT NULL CHECK(derivation_kind IN ({_allowed(DerivationKind)})),
  evidence_node_ids_json TEXT NOT NULL DEFAULT '[]',
  analyzer_version TEXT NOT NULL,
  analysis_run_id TEXT NOT NULL REFERENCES analysis_runs(id),
  metadata_json TEXT NOT NULL DEFAULT '{{}}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS evidence(
  id TEXT PRIMARY KEY,
  edge_id TEXT NOT NULL REFERENCES security_edges(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK(source IN ({_allowed(EvidenceSource)})),
  file_path TEXT NOT NULL,
  line INTEGER,
  column_no INTEGER,
  artifact_hash TEXT,
  compilation_unit_id TEXT REFERENCES compilation_units(id),
  detail_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(edge_id, source, file_path, line, column_no)
);
CREATE TABLE IF NOT EXISTS coverage_gaps(
  id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT REFERENCES source_snapshots(id),
  scope_id TEXT REFERENCES scopes(id),
  compilation_unit_id TEXT REFERENCES compilation_units(id),
  commit_hash TEXT,
  analysis_run_id TEXT NOT NULL REFERENCES analysis_runs(id),
  category TEXT NOT NULL,
  file_path TEXT,
  line INTEGER,
  column_no INTEGER,
  detail TEXT NOT NULL,
  analyzer TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS security_findings(
  id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT REFERENCES source_snapshots(id),
  scope_id TEXT REFERENCES scopes(id),
  compilation_unit_id TEXT REFERENCES compilation_units(id),
  commit_hash TEXT,
  analysis_run_id TEXT NOT NULL REFERENCES analysis_runs(id),
  contract_name TEXT NOT NULL,
  bucket TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence TEXT NOT NULL CHECK(confidence IN ({_allowed(Confidence)})),
  validation_status TEXT NOT NULL CHECK(validation_status IN ({_allowed(ValidationStatus)})),
  file_path TEXT,
  line INTEGER,
  column_no INTEGER,
  offset INTEGER,
  length INTEGER,
  analyzer TEXT NOT NULL,
  what TEXT NOT NULL,
  why TEXT NOT NULL,
  version_note TEXT NOT NULL,
  references_json TEXT NOT NULL DEFAULT '[]',
  metadata_json TEXT NOT NULL DEFAULT '{{}}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_coverage_events(
  id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id),
  scope_id TEXT NOT NULL REFERENCES scopes(id),
  subject_node_id TEXT NOT NULL REFERENCES security_nodes(id),
  sequence INTEGER NOT NULL CHECK(sequence > 0),
  coverage_state TEXT NOT NULL CHECK(coverage_state IN ('inspected','investigated')),
  assessment_outcome TEXT NOT NULL CHECK(
    assessment_outcome IN ('unassessed','no_issue_identified')
  ),
  review_state TEXT NOT NULL CHECK(review_state IN ('none','requires_review')),
  work_summary TEXT NOT NULL CHECK(length(trim(work_summary)) > 0),
  review_reason TEXT,
  actor TEXT NOT NULL CHECK(length(trim(actor)) > 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(
    assessment_outcome != 'no_issue_identified' OR coverage_state = 'investigated'
  ),
  CHECK(
    review_state != 'requires_review' OR COALESCE(length(trim(review_reason)), 0) > 0
  ),
  UNIQUE(subject_node_id, sequence)
);
CREATE TABLE IF NOT EXISTS audit_coverage_event_references(
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL REFERENCES audit_coverage_events(id) ON DELETE CASCADE,
  coverage_gap_id TEXT REFERENCES coverage_gaps(id),
  security_edge_id TEXT REFERENCES security_edges(id),
  evidence_id TEXT REFERENCES evidence(id),
  security_finding_id TEXT REFERENCES security_findings(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(
    (coverage_gap_id IS NOT NULL) + (security_edge_id IS NOT NULL)
    + (evidence_id IS NOT NULL) + (security_finding_id IS NOT NULL) = 1
  )
);
CREATE TABLE IF NOT EXISTS compiler_codegraph_crosswalk(
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  security_node_id TEXT NOT NULL REFERENCES security_nodes(id) ON DELETE CASCADE,
  codegraph_node_id TEXT,
  match_method TEXT NOT NULL,
  evidence_json TEXT NOT NULL,
  confidence TEXT NOT NULL CHECK(confidence IN ({_allowed(Confidence)})),
  validation_status TEXT NOT NULL CHECK(validation_status IN ({_allowed(ValidationStatus)})),
  ambiguity_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS abi_compiler_crosswalk(
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  abi_node_id TEXT NOT NULL REFERENCES security_nodes(id) ON DELETE CASCADE,
  compiler_function_node_id TEXT REFERENCES security_nodes(id) ON DELETE CASCADE,
  canonical_signature TEXT NOT NULL,
  selector TEXT,
  match_method TEXT NOT NULL,
  confidence TEXT NOT NULL CHECK(confidence IN ({_allowed(Confidence)})),
  validation_status TEXT NOT NULL CHECK(validation_status IN ({_allowed(ValidationStatus)})),
  ambiguity_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS analysis_run_security_nodes(
  analysis_run_id TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
  security_node_id TEXT NOT NULL REFERENCES security_nodes(id) ON DELETE CASCADE,
  PRIMARY KEY(analysis_run_id, security_node_id)
);
CREATE TABLE IF NOT EXISTS analysis_run_security_edges(
  analysis_run_id TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
  security_edge_id TEXT NOT NULL REFERENCES security_edges(id) ON DELETE CASCADE,
  PRIMARY KEY(analysis_run_id, security_edge_id)
);
CREATE TABLE IF NOT EXISTS analysis_run_security_findings(
  analysis_run_id TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
  security_finding_id TEXT NOT NULL REFERENCES security_findings(id) ON DELETE CASCADE,
  PRIMARY KEY(analysis_run_id, security_finding_id)
);
CREATE TABLE IF NOT EXISTS analysis_run_coverage_gaps(
  analysis_run_id TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
  coverage_gap_id TEXT NOT NULL REFERENCES coverage_gaps(id) ON DELETE CASCADE,
  PRIMARY KEY(analysis_run_id, coverage_gap_id)
);
CREATE TABLE IF NOT EXISTS analysis_run_structural_entities(
  analysis_run_id TEXT NOT NULL REFERENCES analysis_runs(id) ON DELETE CASCADE,
  entity_kind TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  PRIMARY KEY(analysis_run_id, entity_kind, entity_id)
);
CREATE TABLE IF NOT EXISTS semantic_indexes(
  id TEXT PRIMARY KEY,
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  scope_id TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
  corpus_kinds_json TEXT NOT NULL,
  corpus_fingerprint TEXT NOT NULL,
  chunk_config_json TEXT NOT NULL,
  chunk_config_fingerprint TEXT NOT NULL,
  model_identity_json TEXT NOT NULL,
  model_fingerprint TEXT NOT NULL,
  source_manifest_hash TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('ready','stale','invalid')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(
    snapshot_id, scope_id, corpus_fingerprint, chunk_config_fingerprint, model_fingerprint
  )
);
CREATE TABLE IF NOT EXISTS semantic_chunks(
  id TEXT PRIMARY KEY,
  index_id TEXT NOT NULL REFERENCES semantic_indexes(id) ON DELETE CASCADE,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  corpus_kind TEXT NOT NULL CHECK(corpus_kind IN ('source','evidence')),
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id) ON DELETE CASCADE,
  scope_id TEXT NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
  repository_id TEXT REFERENCES repositories(id),
  source_file_path TEXT,
  source_file_hash TEXT,
  start_offset INTEGER,
  end_offset INTEGER,
  start_line INTEGER,
  end_line INTEGER,
  evidence_id TEXT REFERENCES evidence(id),
  edge_id TEXT REFERENCES security_edges(id),
  evidence_source TEXT,
  evidence_file_path TEXT,
  evidence_line INTEGER,
  evidence_column INTEGER,
  content_hash TEXT NOT NULL,
  evidence_detail_hash TEXT,
  content TEXT NOT NULL,
  CHECK(
    (corpus_kind='source' AND source_file_path IS NOT NULL AND source_file_hash IS NOT NULL
     AND start_offset IS NOT NULL AND end_offset IS NOT NULL AND start_line IS NOT NULL
     AND end_line IS NOT NULL AND evidence_id IS NULL AND edge_id IS NULL)
    OR
    (corpus_kind='evidence' AND evidence_id IS NOT NULL AND edge_id IS NOT NULL
     AND evidence_source IS NOT NULL AND evidence_detail_hash IS NOT NULL)
  ),
  UNIQUE(index_id, ordinal),
  UNIQUE(index_id, id)
);
CREATE TABLE IF NOT EXISTS semantic_embeddings(
  index_id TEXT NOT NULL REFERENCES semantic_indexes(id) ON DELETE CASCADE,
  chunk_id TEXT NOT NULL,
  model_fingerprint TEXT NOT NULL,
  dimension INTEGER NOT NULL CHECK(dimension > 0),
  normalized_vector_json TEXT NOT NULL,
  PRIMARY KEY(index_id, chunk_id),
  FOREIGN KEY(index_id, chunk_id)
    REFERENCES semantic_chunks(index_id, id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS investigations(
  id TEXT PRIMARY KEY,
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id),
  scope_id TEXT NOT NULL REFERENCES scopes(id),
  operator TEXT NOT NULL CHECK(length(trim(operator)) > 0),
  purpose TEXT NOT NULL CHECK(length(trim(purpose)) > 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS investigation_context_items(
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  invocation_id TEXT NOT NULL REFERENCES investigation_invocations(id) ON DELETE CASCADE,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  kind TEXT NOT NULL CHECK(kind IN (
    'graph_query','semantic_result','exact_reference','tool_result'
  )),
  canonical_json TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  coverage_gap_id TEXT REFERENCES coverage_gaps(id),
  security_edge_id TEXT REFERENCES security_edges(id),
  evidence_id TEXT REFERENCES evidence(id),
  security_finding_id TEXT REFERENCES security_findings(id),
  semantic_chunk_id TEXT REFERENCES semantic_chunks(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(invocation_id, ordinal)
);
CREATE TABLE IF NOT EXISTS investigation_invocations(
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  profile_name TEXT NOT NULL CHECK(length(trim(profile_name)) > 0),
  profile_snapshot_json TEXT NOT NULL,
  profile_fingerprint TEXT NOT NULL,
  adapter_id TEXT NOT NULL,
  adapter_version TEXT NOT NULL,
  provider_family TEXT NOT NULL,
  endpoint_identity TEXT NOT NULL,
  requested_model TEXT NOT NULL,
  resolved_model TEXT,
  model_identity_state TEXT NOT NULL CHECK(
    model_identity_state IN ('resolved','identity_unresolved')
  ),
  generation_parameters_json TEXT NOT NULL,
  context_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('running','succeeded','failed')),
  started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  completed_at TEXT,
  prompt_hash TEXT,
  response_hash TEXT,
  failure_class TEXT,
  failure_code TEXT,
  failure_message TEXT
);
CREATE TABLE IF NOT EXISTS investigation_proposals(
  id TEXT PRIMARY KEY,
  invocation_id TEXT NOT NULL REFERENCES investigation_invocations(id) ON DELETE CASCADE,
  proposal_hash TEXT NOT NULL,
  response_hash TEXT NOT NULL,
  parser_id TEXT NOT NULL,
  parser_version TEXT NOT NULL,
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  suggested_kind TEXT NOT NULL CHECK(suggested_kind IN ('observation','hypothesis')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(invocation_id, ordinal),
  UNIQUE(invocation_id, proposal_hash)
);
CREATE TABLE IF NOT EXISTS investigation_encrypted_bodies(
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  invocation_id TEXT REFERENCES investigation_invocations(id) ON DELETE CASCADE,
  action_id TEXT REFERENCES investigation_operator_actions(id) DEFERRABLE INITIALLY DEFERRED,
  body_type TEXT NOT NULL CHECK(body_type IN (
    'rendered_prompt','tool_turn_prompt','raw_response','accepted_claim_text','operator_rationale'
  )),
  key_id TEXT NOT NULL CHECK(length(trim(key_id)) > 0),
  algorithm TEXT NOT NULL CHECK(algorithm = 'aes-256-gcm'),
  algorithm_version TEXT NOT NULL,
  nonce BLOB NOT NULL,
  ciphertext BLOB NOT NULL,
  authentication_tag BLOB NOT NULL,
  aad_hash TEXT NOT NULL,
  plaintext_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(
    (body_type IN ('rendered_prompt','tool_turn_prompt','raw_response')
     AND invocation_id IS NOT NULL AND action_id IS NULL)
    OR
    (body_type IN ('accepted_claim_text','operator_rationale')
     AND invocation_id IS NOT NULL AND action_id IS NOT NULL)
  )
);
CREATE TABLE IF NOT EXISTS investigation_operator_actions(
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  invocation_id TEXT NOT NULL REFERENCES investigation_invocations(id) ON DELETE CASCADE,
  proposal_id TEXT NOT NULL REFERENCES investigation_proposals(id),
  action_kind TEXT NOT NULL CHECK(action_kind IN ('accept','dismiss','reject')),
  operator TEXT NOT NULL CHECK(length(trim(operator)) > 0),
  rationale_body_id TEXT REFERENCES investigation_encrypted_bodies(id)
    DEFERRABLE INITIALLY DEFERRED,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS investigation_claims(
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  invocation_id TEXT NOT NULL REFERENCES investigation_invocations(id) ON DELETE CASCADE,
  proposal_id TEXT NOT NULL REFERENCES investigation_proposals(id),
  action_id TEXT NOT NULL UNIQUE REFERENCES investigation_operator_actions(id),
  kind TEXT NOT NULL CHECK(kind IN ('observation','hypothesis')),
  accepted_text_body_id TEXT NOT NULL UNIQUE REFERENCES investigation_encrypted_bodies(id),
  accepted_text_hash TEXT NOT NULL,
  operator TEXT NOT NULL CHECK(length(trim(operator)) > 0),
  edited INTEGER NOT NULL CHECK(edited IN (0,1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS investigation_claim_references(
  id TEXT PRIMARY KEY,
  claim_id TEXT NOT NULL REFERENCES investigation_claims(id) ON DELETE CASCADE,
  coverage_gap_id TEXT REFERENCES coverage_gaps(id),
  security_edge_id TEXT REFERENCES security_edges(id),
  evidence_id TEXT REFERENCES evidence(id),
  security_finding_id TEXT REFERENCES security_findings(id),
  semantic_chunk_id TEXT REFERENCES semantic_chunks(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(
    (coverage_gap_id IS NOT NULL) + (security_edge_id IS NOT NULL) + (evidence_id IS NOT NULL)
    + (security_finding_id IS NOT NULL) + (semantic_chunk_id IS NOT NULL) = 1
  )
);
CREATE TABLE IF NOT EXISTS investigation_reencryption_events(
  id TEXT PRIMARY KEY,
  old_body_id TEXT NOT NULL REFERENCES investigation_encrypted_bodies(id),
  new_body_id TEXT NOT NULL REFERENCES investigation_encrypted_bodies(id),
  operator TEXT NOT NULL CHECK(length(trim(operator)) > 0),
  reason TEXT NOT NULL CHECK(length(trim(reason)) > 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(old_body_id <> new_body_id),
  UNIQUE(old_body_id, new_body_id)
);
CREATE TABLE IF NOT EXISTS investigation_transcript_exports(
  id TEXT PRIMARY KEY,
  encrypted_body_id TEXT NOT NULL REFERENCES investigation_encrypted_bodies(id),
  invocation_id TEXT NOT NULL REFERENCES investigation_invocations(id),
  operator TEXT NOT NULL CHECK(length(trim(operator)) > 0),
  output_path TEXT NOT NULL CHECK(length(trim(output_path)) > 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS model_read_worklists(
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id),
  scope_id TEXT NOT NULL REFERENCES scopes(id),
  manifest_hash TEXT NOT NULL,
  created_by TEXT NOT NULL CHECK(length(trim(created_by)) > 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(investigation_id, snapshot_id, scope_id, manifest_hash)
);
CREATE TABLE IF NOT EXISTS model_read_items(
  id TEXT PRIMARY KEY,
  worklist_id TEXT NOT NULL REFERENCES model_read_worklists(id) ON DELETE CASCADE,
  stable_key TEXT NOT NULL,
  name TEXT NOT NULL,
  subject_kind TEXT NOT NULL CHECK(subject_kind IN ('source','relationship','gap')),
  category TEXT NOT NULL,
  dependency_reason TEXT NOT NULL CHECK(length(trim(dependency_reason)) > 0),
  initial_priority INTEGER NOT NULL CHECK(initial_priority >= 0),
  ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
  file_path TEXT,
  file_hash TEXT,
  compilation_unit_id TEXT,
  ast_id INTEGER,
  start_offset INTEGER,
  end_offset INTEGER,
  reference_json TEXT NOT NULL DEFAULT '{{}}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(
    (start_offset IS NULL AND end_offset IS NULL)
    OR (start_offset IS NOT NULL AND end_offset IS NOT NULL AND end_offset > start_offset)
  ),
  UNIQUE(worklist_id, stable_key),
  UNIQUE(worklist_id, ordinal)
);
CREATE TABLE IF NOT EXISTS model_read_events(
  id TEXT PRIMARY KEY,
  worklist_id TEXT NOT NULL REFERENCES model_read_worklists(id) ON DELETE CASCADE,
  item_id TEXT NOT NULL REFERENCES model_read_items(id) ON DELETE CASCADE,
  sequence INTEGER NOT NULL CHECK(sequence > 0),
  event_kind TEXT NOT NULL CHECK(event_kind IN (
    'presented','needs_context','complete','blocked','reprioritized'
  )),
  invocation_id TEXT REFERENCES investigation_invocations(id),
  actor TEXT NOT NULL CHECK(length(trim(actor)) > 0),
  source_hash TEXT,
  priority INTEGER CHECK(priority IS NULL OR priority >= 0),
  detail_json TEXT NOT NULL DEFAULT '{{}}',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(
    (event_kind='reprioritized' AND priority IS NOT NULL AND invocation_id IS NULL)
    OR
    (event_kind!='reprioritized' AND priority IS NULL AND invocation_id IS NOT NULL)
  ),
  UNIQUE(item_id, sequence)
);
CREATE TABLE IF NOT EXISTS reconciliations(
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
  repository_id TEXT NOT NULL REFERENCES repositories(id),
  snapshot_id TEXT NOT NULL REFERENCES source_snapshots(id),
  scope_id TEXT NOT NULL REFERENCES scopes(id),
  claim_id TEXT REFERENCES investigation_claims(id),
  proposal_id TEXT REFERENCES investigation_proposals(id),
  request_hash TEXT NOT NULL,
  result_hash TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK(outcome IN (
    'matched','graph_gap','model_unsupported','ambiguous'
  )),
  reason_code TEXT NOT NULL CHECK(length(trim(reason_code)) > 0),
  query_hash TEXT,
  source_hashes_json TEXT NOT NULL DEFAULT '[]',
  evidence_hashes_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK((claim_id IS NOT NULL) + (proposal_id IS NOT NULL) <= 1)
);
CREATE TABLE IF NOT EXISTS reconciliation_references(
  id TEXT PRIMARY KEY,
  reconciliation_id TEXT NOT NULL REFERENCES reconciliations(id) ON DELETE CASCADE,
  reference_kind TEXT NOT NULL CHECK(reference_kind IN (
    'security_node','security_edge','coverage_gap','evidence','security_finding',
    'investigation_claim','investigation_proposal','source'
  )),
  reference_id TEXT,
  file_path TEXT,
  file_hash TEXT,
  start_offset INTEGER,
  end_offset INTEGER,
  content_hash TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK(
    (reference_kind='source' AND file_path IS NOT NULL AND file_hash IS NOT NULL)
    OR
    (reference_kind!='source' AND reference_id IS NOT NULL)
  ),
  CHECK(
    (start_offset IS NULL AND end_offset IS NULL)
    OR (start_offset IS NOT NULL AND end_offset IS NOT NULL AND end_offset > start_offset)
  )
);
CREATE INDEX IF NOT EXISTS idx_model_read_worklists_boundary
  ON model_read_worklists(investigation_id, snapshot_id, scope_id, created_at);
CREATE INDEX IF NOT EXISTS idx_model_read_items_order
  ON model_read_items(worklist_id, initial_priority, ordinal, stable_key);
CREATE INDEX IF NOT EXISTS idx_model_read_events_item
  ON model_read_events(item_id, sequence);
CREATE INDEX IF NOT EXISTS idx_reconciliations_boundary
  ON reconciliations(investigation_id, snapshot_id, scope_id, created_at);
CREATE INDEX IF NOT EXISTS idx_security_edges_source ON security_edges(source_node_id);
CREATE INDEX IF NOT EXISTS idx_security_edges_target ON security_edges(target_node_id);
CREATE INDEX IF NOT EXISTS idx_security_edges_relationship ON security_edges(relationship);
CREATE INDEX IF NOT EXISTS idx_coverage_gaps_category ON coverage_gaps(category);
CREATE INDEX IF NOT EXISTS idx_security_findings_bucket ON security_findings(bucket);
CREATE INDEX IF NOT EXISTS idx_security_findings_status ON security_findings(validation_status);
CREATE INDEX IF NOT EXISTS idx_security_findings_run ON security_findings(analysis_run_id);
CREATE INDEX IF NOT EXISTS idx_audit_coverage_events_boundary
  ON audit_coverage_events(snapshot_id, scope_id, subject_node_id, sequence);
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_coverage_event_gap
  ON audit_coverage_event_references(event_id, coverage_gap_id)
  WHERE coverage_gap_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_coverage_event_edge
  ON audit_coverage_event_references(event_id, security_edge_id)
  WHERE security_edge_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_coverage_event_evidence
  ON audit_coverage_event_references(event_id, evidence_id)
  WHERE evidence_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_coverage_event_finding
  ON audit_coverage_event_references(event_id, security_finding_id)
  WHERE security_finding_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_analysis_runs_snapshot_scope
  ON analysis_runs(snapshot_id, scope_id, run_kind, status);
CREATE INDEX IF NOT EXISTS idx_crosswalk_security_node
  ON compiler_codegraph_crosswalk(security_node_id);
CREATE INDEX IF NOT EXISTS idx_abi_crosswalk_node
  ON abi_compiler_crosswalk(abi_node_id);
CREATE INDEX IF NOT EXISTS idx_run_security_edges_edge
  ON analysis_run_security_edges(security_edge_id);
CREATE INDEX IF NOT EXISTS idx_run_security_findings_finding
  ON analysis_run_security_findings(security_finding_id);
CREATE INDEX IF NOT EXISTS idx_run_coverage_gaps_gap
  ON analysis_run_coverage_gaps(coverage_gap_id);
CREATE INDEX IF NOT EXISTS idx_semantic_indexes_boundary
  ON semantic_indexes(snapshot_id, scope_id, model_fingerprint, state);
CREATE INDEX IF NOT EXISTS idx_semantic_chunks_index_kind
  ON semantic_chunks(index_id, corpus_kind, ordinal);
CREATE INDEX IF NOT EXISTS idx_investigations_boundary
  ON investigations(repository_id, snapshot_id, scope_id, created_at);
CREATE INDEX IF NOT EXISTS idx_investigation_invocations_investigation
  ON investigation_invocations(investigation_id, started_at);
CREATE INDEX IF NOT EXISTS idx_investigation_proposals_invocation
  ON investigation_proposals(invocation_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_investigation_claims_investigation
  ON investigation_claims(investigation_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS uq_investigation_body_invocation_type
  ON investigation_encrypted_bodies(invocation_id, body_type, key_id)
  WHERE action_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_investigation_body_action_type
  ON investigation_encrypted_bodies(action_id, body_type, key_id)
  WHERE action_id IS NOT NULL;
"""


class SecurityGraph:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.connection: sqlite3.Connection | None = None
        self._transaction_depth = 0

    def _db(self) -> sqlite3.Connection:
        if self.connection is None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.connection = sqlite3.connect(self.path)
            self.connection.execute("PRAGMA foreign_keys=ON")
            self.connection.execute("PRAGMA busy_timeout=5000")
        return self.connection

    def migrate(self) -> None:
        db = self._db()
        has_versions = db.execute(
            """
            SELECT 1 FROM sqlite_master
            WHERE type='table' AND name='schema_versions'
            """
        ).fetchone()
        current = (
            db.execute("SELECT MAX(version) FROM schema_versions").fetchone()[0]
            if has_versions
            else None
        )
        if current is None:
            _execute_schema(db)
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (
                    SCHEMA_VERSION,
                    "Snapshot, scope, provenance, lifecycle, and audit coverage schema",
                ),
            )
        elif int(current) == 1:
            self._migrate_v1_to_v2()
            self._migrate_v2_to_v3()
            self._migrate_v3_to_v4()
            self._migrate_v4_to_v5()
            self._migrate_v5_to_v6()
            self._migrate_v6_to_v7()
            self._migrate_v7_to_v8()
            self._migrate_v8_to_v9()
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 2:
            self._migrate_v2_to_v3()
            self._migrate_v3_to_v4()
            self._migrate_v4_to_v5()
            self._migrate_v5_to_v6()
            self._migrate_v6_to_v7()
            self._migrate_v7_to_v8()
            self._migrate_v8_to_v9()
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 3:
            self._migrate_v3_to_v4()
            self._migrate_v4_to_v5()
            self._migrate_v5_to_v6()
            self._migrate_v6_to_v7()
            self._migrate_v7_to_v8()
            self._migrate_v8_to_v9()
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 4:
            self._migrate_v4_to_v5()
            self._migrate_v5_to_v6()
            self._migrate_v6_to_v7()
            self._migrate_v7_to_v8()
            self._migrate_v8_to_v9()
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 5:
            self._migrate_v5_to_v6()
            self._migrate_v6_to_v7()
            self._migrate_v7_to_v8()
            self._migrate_v8_to_v9()
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 6:
            self._migrate_v6_to_v7()
            self._migrate_v7_to_v8()
            self._migrate_v8_to_v9()
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 7:
            self._migrate_v7_to_v8()
            self._migrate_v8_to_v9()
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 8:
            self._migrate_v8_to_v9()
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 9:
            self._migrate_v9_to_v10()
            self._migrate_v10_to_v11()
        elif int(current) == 10:
            self._migrate_v10_to_v11()
        elif int(current) > SCHEMA_VERSION:
            raise RuntimeError(
                f"security graph schema {current} is newer than supported {SCHEMA_VERSION}"
            )
        else:
            _execute_schema(db)
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_analysis_runs_superseded_by "
            "ON analysis_runs(superseded_by_run_id)"
        )
        violations = db.execute("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise RuntimeError(f"security graph foreign-key violations: {violations[:5]}")
        integrity = db.execute("PRAGMA integrity_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise RuntimeError(f"security graph integrity check failed: {integrity}")
        db.commit()

    def _migrate_v2_to_v3(self) -> None:
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            _execute_schema(db)
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (3, "Evidence-backed security findings and qualification lifecycle"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _migrate_v3_to_v4(self) -> None:
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            _execute_schema(db)
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (4, "Analysis-run ownership for persisted security findings"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _migrate_v4_to_v5(self) -> None:
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            columns = {
                str(row[1]) for row in db.execute("PRAGMA table_info(analysis_runs)").fetchall()
            }
            if "superseded_by_run_id" not in columns:
                db.execute(
                    "ALTER TABLE analysis_runs ADD COLUMN superseded_by_run_id "
                    "TEXT REFERENCES analysis_runs(id)"
                )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_analysis_runs_superseded_by "
                "ON analysis_runs(superseded_by_run_id)"
            )
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (5, "Explicit analysis-run supersession lineage"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _migrate_v5_to_v6(self) -> None:
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            columns = {
                str(row[1]) for row in db.execute("PRAGMA table_info(security_edges)").fetchall()
            }
            if "derivation_kind" not in columns:
                db.execute(
                    "ALTER TABLE security_edges ADD COLUMN derivation_kind TEXT "
                    "NOT NULL DEFAULT 'semantic_derived'"
                )
            if "evidence_node_ids_json" not in columns:
                db.execute(
                    "ALTER TABLE security_edges ADD COLUMN evidence_node_ids_json TEXT "
                    "NOT NULL DEFAULT '[]'"
                )
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (6, "Semantic-edge derivation evidence"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _migrate_v6_to_v7(self) -> None:
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            _execute_schema(db)
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (7, "Append-only audit coverage ledger"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _migrate_v7_to_v8(self) -> None:
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            invalid = db.execute(
                """
                SELECT COUNT(*) FROM audit_coverage_events
                WHERE review_state='requires_review'
                  AND COALESCE(length(trim(review_reason)), 0) = 0
                """
            ).fetchone()
            if invalid is not None and int(invalid[0]) > 0:
                raise RuntimeError(
                    "cannot migrate audit coverage events requiring review without a reason"
                )
            db.execute("ALTER TABLE audit_coverage_events RENAME TO audit_coverage_events_v7")
            db.execute(
                "ALTER TABLE audit_coverage_event_references "
                "RENAME TO audit_coverage_event_references_v7"
            )
            _execute_schema(db)
            db.execute(
                """
                INSERT INTO audit_coverage_events(
                  id, repository_id, snapshot_id, scope_id, subject_node_id, sequence,
                  coverage_state, assessment_outcome, review_state, work_summary,
                  review_reason, actor, created_at
                )
                SELECT id, repository_id, snapshot_id, scope_id, subject_node_id, sequence,
                       coverage_state, assessment_outcome, review_state, work_summary,
                       review_reason, actor, created_at
                FROM audit_coverage_events_v7
                """
            )
            db.execute(
                """
                INSERT INTO audit_coverage_event_references(
                  id, event_id, coverage_gap_id, security_edge_id, evidence_id,
                  security_finding_id, created_at
                )
                SELECT id, event_id, coverage_gap_id, security_edge_id, evidence_id,
                       security_finding_id, created_at
                FROM audit_coverage_event_references_v7
                """
            )
            db.execute("DROP TABLE audit_coverage_event_references_v7")
            db.execute("DROP TABLE audit_coverage_events_v7")
            _execute_schema(db)
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (8, "Audit coverage review-reason null constraint correction"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _migrate_v1_to_v2(self) -> None:
        db = self._db()
        legacy_tables = (
            "coverage_gaps",
            "evidence",
            "security_edges",
            "security_nodes",
            "codegraph_nodes",
            "analysis_runs",
            "repositories",
        )
        db.commit()
        db.execute("PRAGMA foreign_keys=OFF")
        try:
            db.execute("BEGIN IMMEDIATE")
            for table in legacy_tables:
                db.execute(f"ALTER TABLE {table} RENAME TO {table}_v1")
            _execute_schema(db)

            repositories = db.execute(
                """
                SELECT id, engagement_id, path, remote, commit_hash, dirty, observed_at
                FROM repositories_v1
                """
            ).fetchall()
            for repository in repositories:
                (
                    repository_id,
                    engagement_id,
                    path,
                    remote,
                    commit_hash,
                    dirty,
                    observed_at,
                ) = repository
                snapshot_id = stable_id("snapshot", "legacy-v1", repository_id)
                scope_id = stable_id("scope", snapshot_id, "legacy-v1")
                db.execute(
                    """
                    INSERT INTO source_snapshots(
                      id, engagement_id, source_kind, origin, source_root,
                      commit_hash, dirty_digest, remote, source_manifest_hash,
                      scope_manifest_hash, compiler_artifact_hashes_json,
                      codegraph_boundary_hashes_json, acquired_at
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        snapshot_id,
                        engagement_id,
                        "git",
                        path,
                        path,
                        commit_hash,
                        None,
                        remote,
                        "legacy-v1-unavailable",
                        "legacy-v1-unavailable",
                        "{}",
                        "{}",
                        observed_at,
                    ),
                )
                db.execute(
                    """
                    INSERT INTO scopes(
                      id, snapshot_id, manifest_hash, paths_json, files_json, metadata_json
                    )
                    VALUES(?,?,?,'[]','[]','{}')
                    """,
                    (scope_id, snapshot_id, "legacy-v1-unavailable"),
                )
                db.execute(
                    """
                    INSERT INTO repositories(
                      id, engagement_id, snapshot_id, path, remote, commit_hash,
                      dirty, dirty_digest, observed_at
                    ) VALUES(?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        repository_id,
                        engagement_id,
                        snapshot_id,
                        path,
                        remote,
                        commit_hash,
                        dirty,
                        None,
                        observed_at,
                    ),
                )

            db.execute(
                """
                INSERT INTO analysis_runs(
                  id, engagement_id, repository_id, snapshot_id, scope_id,
                  run_kind, target_path, commit_hash, dirty, codegraph_path,
                  codegraph_schema, compiler_version, foundry_version,
                  analyzer_version, artifact_hashes_json, started_at,
                  completed_at, status, error_summary
                )
                SELECT a.id, a.engagement_id, a.repository_id, r.snapshot_id,
                       s.id, a.run_kind, a.target_path, a.commit_hash, a.dirty,
                       a.codegraph_path, a.codegraph_schema, a.compiler_version,
                       a.foundry_version, a.analyzer_version,
                       a.artifact_hashes_json, a.started_at, a.completed_at,
                       a.status, NULL
                FROM analysis_runs_v1 a
                JOIN repositories r ON r.id=a.repository_id
                JOIN scopes s ON s.snapshot_id=r.snapshot_id
                """
            )
            db.execute(
                """
                INSERT INTO codegraph_nodes(
                  id, repository_id, snapshot_id, codegraph_node_id, kind, name,
                  qualified_name, file_path, language, start_line, end_line,
                  start_column, end_column, signature, provenance
                )
                SELECT n.id, n.repository_id, r.snapshot_id, n.codegraph_node_id,
                       n.kind, n.name, n.qualified_name, n.file_path, n.language,
                       n.start_line, n.end_line, n.start_column, n.end_column,
                       n.signature, n.provenance
                FROM codegraph_nodes_v1 n
                JOIN repositories r ON r.id=n.repository_id
                """
            )
            db.execute(
                """
                INSERT INTO security_nodes(
                  id, stable_key, category, name, repository_id, snapshot_id,
                  scope_id, compilation_unit_id, commit_hash, in_scope,
                  codegraph_node_id, file_path, line, column_no, metadata_json,
                  created_at
                )
                SELECT n.id, n.stable_key, n.category, n.name, n.repository_id,
                       r.snapshot_id, s.id, NULL, n.commit_hash, 1,
                       n.codegraph_node_id, n.file_path, n.line, n.column_no,
                       n.metadata_json, n.created_at
                FROM security_nodes_v1 n
                JOIN repositories r ON r.id=n.repository_id
                JOIN scopes s ON s.snapshot_id=r.snapshot_id
                """
            )
            db.execute(
                """
                INSERT INTO security_edges(
                  id, source_node_id, target_node_id, relationship,
                  repository_id, snapshot_id, scope_id, compilation_unit_id,
                  commit_hash, in_scope, file_path, line, column_no,
                  evidence_source, confidence, validation_status,
                  analyzer_version, analysis_run_id, metadata_json, created_at
                )
                SELECT e.id, e.source_node_id, e.target_node_id, e.relationship,
                       e.repository_id, r.snapshot_id, s.id, NULL, e.commit_hash,
                       1, e.file_path, e.line, e.column_no, e.evidence_source,
                       e.confidence, e.validation_status, e.analyzer_version,
                       e.analysis_run_id, e.metadata_json, e.created_at
                FROM security_edges_v1 e
                JOIN repositories r ON r.id=e.repository_id
                JOIN scopes s ON s.snapshot_id=r.snapshot_id
                """
            )
            db.execute(
                """
                INSERT INTO evidence(
                  id, edge_id, source, file_path, line, column_no,
                  artifact_hash, compilation_unit_id, detail_json, created_at
                )
                SELECT id, edge_id, source, file_path, line, column_no,
                       artifact_hash, NULL, detail_json, created_at
                FROM evidence_v1
                """
            )
            db.execute(
                """
                INSERT INTO coverage_gaps(
                  id, repository_id, snapshot_id, scope_id, compilation_unit_id,
                  commit_hash, analysis_run_id, category, file_path, line,
                  detail, analyzer, created_at
                )
                SELECT g.id, g.repository_id, r.snapshot_id, s.id, NULL,
                       g.commit_hash, g.analysis_run_id, g.category, g.file_path,
                       g.line, g.detail, g.analyzer, g.created_at
                FROM coverage_gaps_v1 g
                JOIN repositories r ON r.id=g.repository_id
                JOIN scopes s ON s.snapshot_id=r.snapshot_id
                """
            )
            db.execute(
                """
                INSERT OR IGNORE INTO analysis_run_security_nodes(
                  analysis_run_id, security_node_id
                )
                SELECT a.id, n.id
                FROM analysis_runs a
                JOIN security_nodes n
                  ON n.repository_id=a.repository_id
                 AND n.commit_hash IS a.commit_hash
                WHERE a.run_kind='ingest'
                """
            )
            db.execute(
                """
                INSERT OR IGNORE INTO analysis_run_security_edges(
                  analysis_run_id, security_edge_id
                )
                SELECT analysis_run_id, id FROM security_edges
                """
            )
            db.execute(
                """
                INSERT OR IGNORE INTO analysis_run_coverage_gaps(
                  analysis_run_id, coverage_gap_id
                )
                SELECT analysis_run_id, id FROM coverage_gaps
                """
            )
            db.execute(
                """
                INSERT OR IGNORE INTO analysis_run_structural_entities(
                  analysis_run_id, entity_kind, entity_id
                )
                SELECT a.id, 'codegraph-node', n.id
                FROM analysis_runs a
                JOIN codegraph_nodes n ON n.repository_id=a.repository_id
                WHERE a.run_kind='ingest'
                """
            )
            for table in legacy_tables:
                db.execute(f"DROP TABLE {table}_v1")
            db.execute(
                """
                INSERT INTO schema_versions(version, description)
                VALUES(2, 'Snapshot, scope, provenance, and lifecycle schema')
                """
            )
            _execute_schema(db)
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.execute("PRAGMA foreign_keys=ON")

    def _migrate_v8_to_v9(self) -> None:
        """Add retrieval-only storage without changing authoritative records."""
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            _execute_schema(db)
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (9, "Snapshot- and model-scoped local semantic retrieval"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _migrate_v9_to_v10(self) -> None:
        """Add append-only, human-gated AI investigation evidence storage."""
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            _execute_schema(db)
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (10, "Provider-neutral AI investigation evidence and human-gated claims"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def _migrate_v10_to_v11(self) -> None:
        """Add append-only model-reading and reconciliation provenance."""
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            _execute_schema(db)
            db.execute(
                "INSERT INTO schema_versions(version, description) VALUES(?,?)",
                (11, "Model-reading worklists and deterministic reconciliation provenance"),
            )
            db.commit()
        except BaseException:
            db.rollback()
            raise

    def query(self, sql: str, params: tuple[object, ...] = ()) -> list[tuple[Any, ...]]:
        return self._db().execute(sql, params).fetchall()

    def scalar(self, sql: str, params: tuple[object, ...] = ()) -> Any:
        row = self._db().execute(sql, params).fetchone()
        return None if row is None else row[0]

    def execute(self, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Cursor:
        cursor = self._db().execute(sql, params)
        self._commit_if_outer()
        return cursor

    def _commit_if_outer(self) -> None:
        if self._transaction_depth == 0:
            self._db().commit()

    @contextmanager
    def transaction(self) -> Iterator[None]:
        db = self._db()
        outermost = self._transaction_depth == 0
        if outermost:
            db.execute("BEGIN")
        self._transaction_depth += 1
        try:
            yield
        except BaseException:
            self._transaction_depth -= 1
            if outermost:
                db.rollback()
            raise
        else:
            self._transaction_depth -= 1
            if outermost:
                db.commit()

    @contextmanager
    def immediate_transaction(self) -> Iterator[None]:
        """Run one ledger write under SQLite's serialized writer lock."""
        if self._transaction_depth:
            raise RuntimeError("immediate transaction cannot nest inside another transaction")
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        self._transaction_depth += 1
        try:
            yield
        except BaseException:
            self._transaction_depth -= 1
            db.rollback()
            raise
        else:
            self._transaction_depth -= 1
            db.commit()

    def record_audit_coverage_event(self, request: AuditCoverageEventRequest) -> dict[str, object]:
        """Append one verified coverage event and its references atomically."""
        request.validate()
        with self.immediate_transaction():
            subject = (
                self._db()
                .execute(
                    """
                SELECT node.id, node.repository_id, node.snapshot_id, node.scope_id, node.category
                FROM security_nodes AS node
                JOIN scopes AS scope
                  ON scope.id=node.scope_id AND scope.snapshot_id=node.snapshot_id
                JOIN source_snapshots AS snapshot ON snapshot.id=node.snapshot_id
                JOIN repositories AS repository
                  ON repository.id=node.repository_id
                 AND repository.engagement_id=snapshot.engagement_id
                 AND (repository.snapshot_id IS NULL OR repository.snapshot_id=snapshot.id)
                WHERE node.stable_key=? AND node.snapshot_id=? AND node.scope_id=?
                """,
                    (request.subject_stable_key, request.snapshot_id, request.scope_id),
                )
                .fetchone()
            )
            if subject is None:
                raise ValueError("subject does not match the supplied snapshot and scope")
            subject_id, repository_id, snapshot_id, scope_id, category = subject
            if category not in {
                SecurityNodeCategory.CONTRACT.value,
                SecurityNodeCategory.FUNCTION.value,
                SecurityNodeCategory.STATE_VARIABLE.value,
            }:
                raise ValueError("subject category is outside the audit coverage universe")
            if snapshot_id != request.snapshot_id or scope_id != request.scope_id:
                raise ValueError("subject does not match the supplied snapshot and scope")

            seen_references: set[tuple[AuditCoverageReferenceKind, str]] = set()
            for reference in request.references:
                key = (reference.kind, reference.identifier)
                if key in seen_references:
                    raise ValueError("duplicate audit coverage reference")
                seen_references.add(key)
                self._validate_audit_coverage_reference_boundary(
                    kind=reference.kind,
                    identifier=reference.identifier,
                    repository_id=str(repository_id),
                    snapshot_id=request.snapshot_id,
                    scope_id=request.scope_id,
                )

            sequence = int(
                self._db()
                .execute(
                    """
                    SELECT COALESCE(MAX(sequence), 0) + 1
                    FROM audit_coverage_events WHERE subject_node_id=?
                    """,
                    (subject_id,),
                )
                .fetchone()[0]
            )
            event_id = stable_id("audit-coverage-event", subject_id, sequence)
            self._db().execute(
                """
                INSERT INTO audit_coverage_events(
                  id, repository_id, snapshot_id, scope_id, subject_node_id, sequence,
                  coverage_state, assessment_outcome, review_state, work_summary,
                  review_reason, actor
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    event_id,
                    repository_id,
                    request.snapshot_id,
                    request.scope_id,
                    subject_id,
                    sequence,
                    request.coverage_state.value,
                    request.assessment_outcome.value,
                    request.review_state.value,
                    request.work_summary,
                    request.review_reason,
                    request.actor,
                ),
            )
            for reference in request.references:
                columns = {
                    AuditCoverageReferenceKind.COVERAGE_GAP: "coverage_gap_id",
                    AuditCoverageReferenceKind.SECURITY_EDGE: "security_edge_id",
                    AuditCoverageReferenceKind.EVIDENCE: "evidence_id",
                    AuditCoverageReferenceKind.SECURITY_FINDING: "security_finding_id",
                }
                column = columns[reference.kind]
                reference_id = stable_id(
                    "audit-coverage-reference", event_id, reference.kind.value, reference.identifier
                )
                self._db().execute(
                    f"""
                    INSERT INTO audit_coverage_event_references(id, event_id, {column})
                    VALUES(?,?,?)
                    """,
                    (reference_id, event_id, reference.identifier),
                )

            row = (
                self._db()
                .execute(
                    """
                SELECT id, repository_id, snapshot_id, scope_id, subject_node_id, sequence,
                       coverage_state, assessment_outcome, review_state, work_summary,
                       review_reason, actor, created_at
                FROM audit_coverage_events WHERE id=?
                """,
                    (event_id,),
                )
                .fetchone()
            )
        assert row is not None
        keys = (
            "id",
            "repository_id",
            "snapshot_id",
            "scope_id",
            "subject_node_id",
            "sequence",
            "coverage_state",
            "assessment_outcome",
            "review_state",
            "work_summary",
            "review_reason",
            "actor",
            "created_at",
        )
        event = dict(zip(keys, row, strict=True))
        current = (
            self._db()
            .execute(
                """
            SELECT coverage_state, assessment_outcome, review_state
            FROM audit_coverage_events
            WHERE subject_node_id=?
            ORDER BY sequence DESC LIMIT 1
            """,
                (event["subject_node_id"],),
            )
            .fetchone()
        )
        assert current is not None
        coverage_state, assessment_outcome, review_state = current
        return {
            "event": event,
            "current_position": {
                "coverage_state": str(coverage_state),
                "assessment_outcome": str(assessment_outcome),
                "review_state": str(review_state),
            },
        }

    def _validate_audit_coverage_reference_boundary(
        self,
        *,
        kind: AuditCoverageReferenceKind,
        identifier: str,
        repository_id: str,
        snapshot_id: str,
        scope_id: str,
    ) -> None:
        queries = {
            AuditCoverageReferenceKind.COVERAGE_GAP: """
                SELECT gap.repository_id, gap.snapshot_id, gap.scope_id,
                       scope.snapshot_id, repository.engagement_id, snapshot.engagement_id,
                       repository.snapshot_id
                FROM coverage_gaps AS gap
                LEFT JOIN scopes AS scope ON scope.id=gap.scope_id
                LEFT JOIN source_snapshots AS snapshot ON snapshot.id=gap.snapshot_id
                LEFT JOIN repositories AS repository ON repository.id=gap.repository_id
                WHERE gap.id=?
            """,
            AuditCoverageReferenceKind.SECURITY_EDGE: """
                SELECT edge.repository_id, edge.snapshot_id, edge.scope_id,
                       scope.snapshot_id, repository.engagement_id, snapshot.engagement_id,
                       repository.snapshot_id
                FROM security_edges AS edge
                LEFT JOIN scopes AS scope ON scope.id=edge.scope_id
                LEFT JOIN source_snapshots AS snapshot ON snapshot.id=edge.snapshot_id
                LEFT JOIN repositories AS repository ON repository.id=edge.repository_id
                WHERE edge.id=?
            """,
            AuditCoverageReferenceKind.EVIDENCE: """
                SELECT edge.repository_id, edge.snapshot_id, edge.scope_id,
                       scope.snapshot_id, repository.engagement_id, snapshot.engagement_id,
                       repository.snapshot_id
                FROM evidence
                JOIN security_edges AS edge ON edge.id=evidence.edge_id
                LEFT JOIN scopes AS scope ON scope.id=edge.scope_id
                LEFT JOIN source_snapshots AS snapshot ON snapshot.id=edge.snapshot_id
                LEFT JOIN repositories AS repository ON repository.id=edge.repository_id
                WHERE evidence.id=?
            """,
            AuditCoverageReferenceKind.SECURITY_FINDING: """
                SELECT finding.repository_id, finding.snapshot_id, finding.scope_id,
                       scope.snapshot_id, repository.engagement_id, snapshot.engagement_id,
                       repository.snapshot_id
                FROM security_findings AS finding
                LEFT JOIN scopes AS scope ON scope.id=finding.scope_id
                LEFT JOIN source_snapshots AS snapshot ON snapshot.id=finding.snapshot_id
                LEFT JOIN repositories AS repository ON repository.id=finding.repository_id
                WHERE finding.id=?
            """,
        }
        row = self._db().execute(queries[kind], (identifier,)).fetchone()
        if row is None:
            raise ValueError(f"audit coverage reference does not exist: {kind.value}:{identifier}")
        (
            record_repository_id,
            record_snapshot_id,
            record_scope_id,
            scope_snapshot_id,
            repository_engagement_id,
            snapshot_engagement_id,
            repository_snapshot_id,
        ) = row
        if (
            (record_repository_id, record_snapshot_id, record_scope_id)
            != (repository_id, snapshot_id, scope_id)
            or scope_snapshot_id != record_snapshot_id
            or repository_engagement_id != snapshot_engagement_id
            or repository_snapshot_id not in (None, record_snapshot_id)
        ):
            raise ValueError(
                "audit coverage reference is outside the subject boundary: "
                f"{kind.value}:{identifier}"
            )

    def upsert_security_node(
        self,
        *,
        stable_key: str,
        category: str | SecurityNodeCategory,
        name: str,
        repository_id: str,
        commit_hash: str | None,
        snapshot_id: str | None = None,
        scope_id: str | None = None,
        compilation_unit_id: str | None = None,
        in_scope: bool = True,
        analysis_run_id: str | None = None,
        codegraph_node_id: str | None = None,
        file_path: str | None = None,
        line: int | None = None,
        column: int | None = None,
        metadata: JsonObject | None = None,
    ) -> str:
        category_value = SecurityNodeCategory(category).value
        owner = snapshot_id or f"{repository_id}:{commit_hash or 'non-git'}"
        node_id = stable_id("node", owner, scope_id or "legacy", stable_key)
        existing = (
            self._db()
            .execute(
                """
            SELECT id FROM security_nodes
            WHERE (
              (? IS NOT NULL AND snapshot_id=? AND scope_id IS ? AND stable_key=?)
              OR
              (? IS NULL AND repository_id=? AND commit_hash IS ? AND stable_key=?)
            )
            LIMIT 1
            """,
                (
                    snapshot_id,
                    snapshot_id,
                    scope_id,
                    stable_key,
                    snapshot_id,
                    repository_id,
                    commit_hash,
                    stable_key,
                ),
            )
            .fetchone()
        )
        if existing:
            node_id = str(existing[0])
            self._db().execute(
                """
                UPDATE security_nodes SET
                  category=?, name=?, compilation_unit_id=COALESCE(?, compilation_unit_id),
                  in_scope=?, codegraph_node_id=COALESCE(?, codegraph_node_id),
                  file_path=COALESCE(?, file_path), line=COALESCE(?, line),
                  column_no=COALESCE(?, column_no), metadata_json=?
                WHERE id=?
                """,
                (
                    category_value,
                    name,
                    compilation_unit_id,
                    int(in_scope),
                    codegraph_node_id,
                    file_path,
                    line,
                    column,
                    json.dumps(metadata or {}, sort_keys=True),
                    node_id,
                ),
            )
        else:
            self._db().execute(
                """
                INSERT INTO security_nodes(
                  id, stable_key, category, name, repository_id, snapshot_id,
                  scope_id, compilation_unit_id, commit_hash, in_scope,
                  codegraph_node_id, file_path, line, column_no, metadata_json
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    node_id,
                    stable_key,
                    category_value,
                    name,
                    repository_id,
                    snapshot_id,
                    scope_id,
                    compilation_unit_id,
                    commit_hash,
                    int(in_scope),
                    codegraph_node_id,
                    file_path,
                    line,
                    column,
                    json.dumps(metadata or {}, sort_keys=True),
                ),
            )
        if analysis_run_id is not None:
            self._db().execute(
                """
                INSERT OR IGNORE INTO analysis_run_security_nodes(
                  analysis_run_id, security_node_id
                ) VALUES(?,?)
                """,
                (analysis_run_id, node_id),
            )
        self._commit_if_outer()
        return node_id

    def insert_relationship(
        self,
        *,
        fact: RelationshipFact,
        source_node_id: str,
        target_node_id: str | None,
        repository_id: str,
        commit_hash: str | None,
        analysis_run_id: str,
        artifact_hash: str | None,
        snapshot_id: str | None = None,
        scope_id: str | None = None,
        compilation_unit_id: str | None = None,
        in_scope: bool = True,
    ) -> bool:
        # Nested expressions can share a start location but have different spans.
        # Preserve legacy identities when no structured span evidence is available.
        source_span = (
            (fact.location.offset, fact.location.length)
            if fact.location.offset is not None or fact.location.length is not None
            else ()
        )
        edge_id = stable_id(
            "edge",
            snapshot_id or repository_id,
            scope_id or commit_hash,
            fact.source_key,
            fact.target_key or fact.unresolved_target,
            fact.relationship.value,
            fact.location.file_path,
            fact.location.line,
            fact.location.column,
            fact.analyzer,
            artifact_hash,
            *source_span,
        )
        cursor = self._db().execute(
            """
            INSERT OR IGNORE INTO security_edges(
              id, source_node_id, target_node_id, relationship, repository_id,
              snapshot_id, scope_id, compilation_unit_id, commit_hash, in_scope,
              file_path, line, column_no, evidence_source, confidence,
              validation_status, derivation_kind, evidence_node_ids_json,
              analyzer_version, analysis_run_id, metadata_json
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                edge_id,
                source_node_id,
                target_node_id,
                fact.relationship.value,
                repository_id,
                snapshot_id,
                scope_id,
                compilation_unit_id,
                commit_hash,
                int(in_scope),
                fact.location.file_path,
                fact.location.line,
                fact.location.column,
                fact.evidence_source.value,
                fact.confidence.value,
                fact.validation_status.value,
                fact.derivation_kind.value,
                json.dumps(sorted(set(fact.evidence_node_ids))),
                fact.analyzer,
                analysis_run_id,
                json.dumps(fact.metadata, sort_keys=True),
            ),
        )
        inserted = cursor.rowcount == 1
        if inserted:
            evidence_id = stable_id(
                "evidence",
                edge_id,
                fact.evidence_source.value,
                fact.location.file_path,
                fact.location.line,
                fact.location.column,
            )
            self._db().execute(
                """
                INSERT OR IGNORE INTO evidence(
                  id, edge_id, source, file_path, line, column_no, artifact_hash,
                  compilation_unit_id, detail_json
                ) VALUES(?,?,?,?,?,?,?,?,?)
                """,
                (
                    evidence_id,
                    edge_id,
                    fact.evidence_source.value,
                    fact.location.file_path,
                    fact.location.line,
                    fact.location.column,
                    artifact_hash,
                    compilation_unit_id,
                    json.dumps(fact.metadata, sort_keys=True),
                ),
            )
        self._db().execute(
            """
            INSERT OR IGNORE INTO analysis_run_security_edges(
              analysis_run_id, security_edge_id
            ) VALUES(?,?)
            """,
            (analysis_run_id, edge_id),
        )
        self._db().execute(
            "UPDATE security_edges SET analysis_run_id=? WHERE id=?",
            (analysis_run_id, edge_id),
        )
        self._commit_if_outer()
        return inserted

    def insert_finding(
        self,
        *,
        finding: Finding,
        contract_name: str,
        repository_id: str,
        commit_hash: str | None,
        analysis_run_id: str,
        snapshot_id: str | None = None,
        scope_id: str | None = None,
        compilation_unit_id: str | None = None,
    ) -> bool:
        location = finding.location
        file_path = location.file_path if location else None
        line = location.line if location else None
        column = location.column if location else None
        offset = location.offset if location else None
        length = location.length if location else None
        references = [item for item in (finding.example_bad, finding.example_good) if item]
        finding_id = stable_id(
            "finding",
            snapshot_id or repository_id,
            scope_id or commit_hash,
            compilation_unit_id,
            contract_name,
            finding.bucket.value,
            finding.title,
            finding.analyzer,
            file_path,
            line,
            offset,
            finding.metadata,
        )
        cursor = self._db().execute(
            """
            INSERT OR IGNORE INTO security_findings(
              id, repository_id, snapshot_id, scope_id, compilation_unit_id,
              commit_hash, analysis_run_id, contract_name, bucket, title, severity,
              confidence, validation_status, file_path, line, column_no, offset, length,
              analyzer, what, why, version_note, references_json, metadata_json
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                finding_id,
                repository_id,
                snapshot_id,
                scope_id,
                compilation_unit_id,
                commit_hash,
                analysis_run_id,
                contract_name,
                finding.bucket.value,
                finding.title,
                finding.severity.value,
                finding.confidence.value,
                finding.validation_status.value,
                file_path,
                line,
                column,
                offset,
                length,
                finding.analyzer,
                finding.what,
                finding.why,
                finding.version_note,
                json.dumps(references, sort_keys=True),
                json.dumps(finding.metadata, sort_keys=True),
            ),
        )
        self._db().execute(
            """
            INSERT OR IGNORE INTO analysis_run_security_findings(
              analysis_run_id, security_finding_id
            ) VALUES(?,?)
            """,
            (analysis_run_id, finding_id),
        )
        self._commit_if_outer()
        return cursor.rowcount == 1

    def insert_gap(
        self,
        *,
        repository_id: str,
        commit_hash: str | None,
        analysis_run_id: str,
        category: str,
        detail: str,
        file_path: str | None = None,
        line: int | None = None,
        analyzer: str | None = None,
        snapshot_id: str | None = None,
        scope_id: str | None = None,
        compilation_unit_id: str | None = None,
    ) -> bool:
        gap_id = stable_id(
            "gap",
            snapshot_id or repository_id,
            scope_id or commit_hash,
            category,
            detail,
            file_path,
            line,
            analyzer,
        )
        cursor = self._db().execute(
            """
            INSERT OR IGNORE INTO coverage_gaps(
              id, repository_id, snapshot_id, scope_id, compilation_unit_id,
              commit_hash, analysis_run_id, category, file_path, line, detail, analyzer
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                gap_id,
                repository_id,
                snapshot_id,
                scope_id,
                compilation_unit_id,
                commit_hash,
                analysis_run_id,
                category,
                file_path,
                line,
                detail,
                analyzer,
            ),
        )
        self._db().execute(
            """
            INSERT OR IGNORE INTO analysis_run_coverage_gaps(
              analysis_run_id, coverage_gap_id
            ) VALUES(?,?)
            """,
            (analysis_run_id, gap_id),
        )
        self._db().execute(
            "UPDATE coverage_gaps SET analysis_run_id=? WHERE id=?",
            (analysis_run_id, gap_id),
        )
        self._commit_if_outer()
        return cursor.rowcount == 1
