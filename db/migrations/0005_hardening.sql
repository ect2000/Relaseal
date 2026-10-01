-- Phase 2/3 review hardening: column-level UPDATE grants for workflow tables.
revoke update on relaseal.risks from relaseal_app;
grant update (status, current_revision, updated_at) on relaseal.risks to relaseal_app;
revoke update on relaseal.incidents from relaseal_app;
grant update (status, corrective_measure_at, notification_submitted_at, owner_user_id, summary) on relaseal.incidents to relaseal_app;
revoke update on relaseal.technical_documents from relaseal_app;
grant update (current_version) on relaseal.technical_documents to relaseal_app;
revoke update on relaseal.requirement_mappings from relaseal_app;
grant update (status, owner_user_id, notes, not_applicable_reason, review_due, updated_by, updated_at) on relaseal.requirement_mappings to relaseal_app;
revoke update on relaseal.product_variants from relaseal_app;
grant update (description, hardware, archived_at) on relaseal.product_variants to relaseal_app;
-- API tokens must reference a real user.
alter table relaseal.api_tokens add constraint api_tokens_created_by_fkey foreign key (created_by) references relaseal.users(id) on delete cascade;
