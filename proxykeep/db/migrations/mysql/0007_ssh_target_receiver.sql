-- SPDX-License-Identifier: GPL-3.0-or-later
-- ProxyKeep schema 7 (MySQL 8.0+): the receiving command of an SSH target (stage 3c), the forced
-- command its authorized_keys line carries. Used only to write the setup block on the
-- target's page, never sent. NULL: not known (targets added before this version).

ALTER TABLE ssh_target ADD receiver VARCHAR(255) NULL;
