# SPDX-License-Identifier: GPL-3.0-or-later
"""Table definitions for queries. The schema itself comes from the SQL migrations;
tests/test_migrate.py checks that both stay in step."""

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, MetaData, String, Table, Text, UniqueConstraint

metadata = MetaData()

schema_version = Table(
    "schema_version", metadata,
    Column("version", Integer, primary_key=True, autoincrement=False),
    Column("applied_at", DateTime, nullable=False),
)

account = Table(
    "account", metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String(64), nullable=False, unique=True),
    Column("password_hash", String(255), nullable=False),
    Column("generation", Integer, nullable=False),
    Column("created_at", DateTime, nullable=False),
    Column("updated_at", DateTime, nullable=False),
)

setting = Table(
    "setting", metadata,
    Column("name", String(64), primary_key=True),
    Column("value", Text, nullable=False),
    Column("updated_at", DateTime, nullable=False),
)

# --- stage 2: certificate switch ------------------------------------------------------------

run = Table(
    "run", metadata,
    Column("id", Integer, primary_key=True),
    Column("kind", String(10), nullable=False),              # switch, undo
    Column("cert_from", Integer, nullable=False),
    Column("cert_to", Integer, nullable=False),
    Column("cert_from_name", String(255), nullable=False),
    Column("cert_to_name", String(255), nullable=False),
    Column("undo_of", Integer, ForeignKey("run.id"), nullable=True),
    Column("actor", String(64), nullable=False),
    Column("started_at", DateTime, nullable=False),
    Column("finished_at", DateTime, nullable=True),
    Column("status", String(10), nullable=False),            # running, ok, error, aborted
    Column("hosts_planned", Integer, nullable=False),
    Column("hosts_done", Integer, nullable=False),
    Column("message", String(64), nullable=True),            # translation key
    Column("params", Text, nullable=True),                   # JSON for the key
)

run_host = Table(
    "run_host", metadata,
    Column("id", Integer, primary_key=True),
    Column("run_id", Integer, ForeignKey("run.id"), nullable=False),
    Column("npm_host_id", Integer, nullable=False),
    Column("domains", Text, nullable=False),                 # comma-separated, lower case
    Column("cert_from", Integer, nullable=False),
    Column("cert_to", Integer, nullable=False),
    Column("status", String(10), nullable=False),            # pending, ok, error, reverted, skipped
    Column("nginx_online", Boolean, nullable=True),
    Column("duration_ms", Integer, nullable=True),
    Column("message", String(64), nullable=True),
    Column("params", Text, nullable=True),
    Column("at", DateTime, nullable=False),
    UniqueConstraint("run_id", "npm_host_id"),
)

run_lock = Table(
    "run_lock", metadata,
    Column("name", String(32), primary_key=True, autoincrement=False),
    Column("holder", String(64), nullable=True),
    Column("run_id", Integer, nullable=True),
    Column("heartbeat_at", DateTime, nullable=True),
)


# stage 2b: certificate uploads and deletions
cert_action = Table(
    "cert_action", metadata,
    Column("id", Integer, primary_key=True),
    Column("kind", String(10), nullable=False),              # upload, delete
    Column("npm_cert_id", Integer, nullable=True),           # set as soon as NPM created the entry
    Column("name", String(255), nullable=False),
    Column("sha256", String(95), nullable=True),
    Column("not_after", DateTime, nullable=True),            # from the certificate, UTC
    Column("actor", String(64), nullable=False),
    Column("started_at", DateTime, nullable=False),
    Column("finished_at", DateTime, nullable=True),
    Column("status", String(10), nullable=False),            # running, ok, error
    Column("message", String(64), nullable=True),            # translation key
    Column("params", Text, nullable=True),                   # JSON for the key (and the hints)
)

change_action = Table(
    "change_action", metadata,
    Column("id", Integer, primary_key=True),
    Column("kind", String(20), nullable=False),              # host_create, host_delete, rewrite_add, ...
    Column("parent_id", Integer, nullable=True),             # the host_create row a rewrite belongs to
    Column("subject", String(255), nullable=False),          # first name of the host, or the rewrite's domain
    Column("npm_host_id", Integer, nullable=True),           # set as soon as NPM created the host
    Column("before_state", Text, nullable=True),             # JSON: the entry before the change
    Column("after_state", Text, nullable=True),              # JSON: the entry after the change
    Column("actor", String(64), nullable=False),
    Column("started_at", DateTime, nullable=False),
    Column("finished_at", DateTime, nullable=True),
    Column("status", String(10), nullable=False),            # running, ok, error
    Column("message", String(64), nullable=True),            # translation key
    Column("params", Text, nullable=True),                   # JSON for the key
)

# stage 3b: SSH targets for chain and key
ssh_target = Table(
    "ssh_target", metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String(64), nullable=False),              # unique among rows not removed (code)
    Column("host", String(255), nullable=False),
    Column("port", Integer, nullable=False),
    Column("username", String(32), nullable=False),
    Column("host_key", Text, nullable=False),                # pinned public key, `type base64`
    Column("push_default", Boolean, nullable=False),         # ticked in the upload form
    Column("last_not_after", DateTime, nullable=True),       # last confirmed answer, UTC
    Column("last_sha256", String(64), nullable=True),
    Column("last_at", DateTime, nullable=True),
    Column("created_at", DateTime, nullable=False),
    Column("updated_at", DateTime, nullable=False),
    Column("removed_at", DateTime, nullable=True),           # removed targets keep their row
    Column("receiver", String(255), nullable=True),          # forced command, only for the setup block
)

# stage 3b: pushes to SSH targets
ssh_push = Table(
    "ssh_push", metadata,
    Column("id", Integer, primary_key=True),
    Column("cert_action_id", Integer, nullable=True),        # the upload it followed, or NULL (form)
    Column("name", String(255), nullable=False),
    Column("sha256", String(64), nullable=False),            # leaf certificate, lower-case hex
    Column("not_after", DateTime, nullable=False),
    Column("actor", String(64), nullable=False),
    Column("started_at", DateTime, nullable=False),
    Column("finished_at", DateTime, nullable=True),
    Column("status", String(10), nullable=False),            # running, done
)

ssh_push_target = Table(
    "ssh_push_target", metadata,
    Column("id", Integer, primary_key=True),
    Column("push_id", Integer, ForeignKey("ssh_push.id"), nullable=False),
    Column("target_id", Integer, nullable=False),
    Column("target_name", String(64), nullable=False),
    Column("address", String(300), nullable=False),
    Column("status", String(10), nullable=False),            # pending, running, done
    Column("color", String(10), nullable=True),              # green, red, yellow
    Column("kind", String(20), nullable=True),               # sshpush.Outcome.kind, or not_delivered
    Column("line", String(255), nullable=True),              # the receiver's line, cleaned
    Column("exit_status", Integer, nullable=True),
    Column("started_at", DateTime, nullable=True),
    Column("finished_at", DateTime, nullable=True),
)

# stage 4c: orders at the ACME CA
acme_order = Table(
    "acme_order", metadata,
    Column("id", Integer, primary_key=True),
    Column("open_slot", Integer, nullable=True, unique=True),   # 1 while running, else NULL: one at a time
    Column("names", Text, nullable=False),                   # comma-separated, as ordered
    Column("directory", Text, nullable=False),               # directory URL of the CA
    Column("actor", String(64), nullable=False),             # "" for an automatic order
    Column("automatic", Boolean, nullable=False),
    Column("status", String(12), nullable=False),            # see proxykeep.acme.orders
    Column("order_url", Text, nullable=True),
    Column("records", Text, nullable=True),                  # JSON [[name, value]]: TXT records to delete
    Column("records_at", DateTime, nullable=True),           # when all of them were set
    Column("answered_at", DateTime, nullable=True),          # when the CA was told to look
    Column("handed_in_at", DateTime, nullable=True),         # when the request (CSR) was last sent
    Column("removals", Integer, nullable=False),
    Column("tries", Integer, nullable=False),
    Column("next_at", DateTime, nullable=True),              # when the background job looks again
    Column("error", String(64), nullable=True),              # translation key order.err.<error>
    Column("params", Text, nullable=True),                   # JSON for the key
    Column("certificate", Text, nullable=True),              # chain as PEM; never the key
    Column("sha256", String(95), nullable=True),
    Column("not_after", DateTime, nullable=True),
    Column("npm_cert_id", Integer, nullable=True),
    Column("cert_action_id", Integer, nullable=True),
    Column("key_until", DateTime, nullable=True),            # the key goes at this time (NULL: at once)
    Column("started_at", DateTime, nullable=False),
    Column("updated_at", DateTime, nullable=False),
    Column("finished_at", DateTime, nullable=True),
    Column("key_gone", Boolean, nullable=False),             # deleted under /data/acme
    Column("store", String(32), nullable=False),             # KeyStore.store_id() of the folder with the key
    Column("version", Integer, nullable=False),              # counts the changes, see orders.save
)

acme_rollout = Table(
    "acme_rollout", metadata,
    Column("order_id", Integer, primary_key=True, autoincrement=False),
    Column("status", String(12), nullable=False),            # see proxykeep.acme.rollout
    Column("cert_from", Integer, nullable=False),            # NPM certificate ids
    Column("cert_to", Integer, nullable=True),
    Column("run_id", Integer, nullable=True),                # the last switch run
    Column("push_id", Integer, nullable=True),               # the last push to SSH targets
    Column("tries", Integer, nullable=False),
    Column("next_at", DateTime, nullable=True),
    Column("error", String(64), nullable=True),              # translation key rollout.err.<error>
    Column("params", Text, nullable=True),                   # JSON for the key
    Column("started_at", DateTime, nullable=False),
    Column("updated_at", DateTime, nullable=False),
    Column("finished_at", DateTime, nullable=True),
)

# stage 3d: targets whose agent fetches the certificate
agent_target = Table(
    "agent_target", metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String(64), nullable=False),
    Column("setup", Text, nullable=True),                    # JSON: what the set-up writes on the target
    Column("push_default", Boolean, nullable=False),
    Column("code_sha256", String(64), nullable=True),        # one-time code of the set-up line
    Column("code_until", DateTime, nullable=True),
    Column("token_sha256", String(64), nullable=True, unique=True),
    Column("public_key", String(64), nullable=True),         # X25519, hex: parcels are encrypted with it
    Column("wrapped_key", String(255), nullable=True),       # its private half, encrypted with the token
    Column("store", String(32), nullable=True),              # store_id() of the folder with the parcels
    Column("paired_at", DateTime, nullable=True),
    Column("address", String(64), nullable=True),            # where the agent connected from last
    Column("hostname", String(64), nullable=True),
    Column("version", String(32), nullable=True),
    Column("seen_at", DateTime, nullable=True),
    Column("last_not_after", DateTime, nullable=True),       # the last confirmed certificate
    Column("last_sha256", String(64), nullable=True),
    Column("last_at", DateTime, nullable=True),
    Column("created_at", DateTime, nullable=False),
    Column("updated_at", DateTime, nullable=False),
    Column("removed_at", DateTime, nullable=True),
)

agent_delivery = Table(
    "agent_delivery", metadata,
    Column("id", Integer, primary_key=True),
    Column("target_id", Integer, nullable=False),
    Column("target_name", String(64), nullable=False),
    Column("cert_action_id", Integer, nullable=True),
    Column("name", String(255), nullable=False),
    Column("sha256", String(64), nullable=False),            # of the leaf
    Column("not_after", DateTime, nullable=False),
    Column("actor", String(64), nullable=False),
    Column("status", String(10), nullable=False),            # new, waiting, done
    Column("color", String(10), nullable=True),
    Column("kind", String(20), nullable=True),               # sshpush.Outcome.kind, or see agents.deliver
    Column("line", String(255), nullable=True),
    Column("exit_status", Integer, nullable=True),
    Column("tries", Integer, nullable=False),
    Column("next_at", DateTime, nullable=True),              # not handed out again before this time
    Column("created_at", DateTime, nullable=False),
    Column("fetched_at", DateTime, nullable=True),
    Column("answered_at", DateTime, nullable=True),
    Column("finished_at", DateTime, nullable=True),
)
