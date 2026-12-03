# SPDX-License-Identifier: GPL-3.0-or-later
"""Database access: SQLAlchemy Core on SQLite (default) or MySQL 8.0+.

Times are stored as naive UTC datetimes. Proxy hosts, certificates and DNS rewrites are
never mirrored into the database; they are always read live.
"""
