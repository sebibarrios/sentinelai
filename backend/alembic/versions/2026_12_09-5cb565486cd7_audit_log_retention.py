"""audit log retention

Revision ID: 5cb565486cd7
Revises: a37cdbd5e9a9

Lets entries past the retention period be deleted (by the nightly prune job), while
the database still refuses to edit any entry or delete a recent one. Without this the
table could only grow. Keep the interval in sync with app.services.audit.RETENTION.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "5cb565486cd7"
down_revision: str | Sequence[str] | None = "a37cdbd5e9a9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' AND OLD.occurred_at < now() - interval '365 days' THEN
                RETURN OLD;  -- past retention: may be pruned
            END IF;
            RAISE EXCEPTION 'audit_logs is append-only (% refused)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$
        """
    )


def downgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only (% refused)', TG_OP
                USING ERRCODE = 'insufficient_privilege';
        END;
        $$
        """
    )
