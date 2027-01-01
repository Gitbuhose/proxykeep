# SPDX-License-Identifier: GPL-3.0-or-later
"""Targets that fetch their certificate themselves (docs/design.md, stage 3d).

An agent on the target asks ProxyKeep every few minutes, over an HTTPS port of its own, and
hands what it gets to the receiving command there. `targets` holds the rows and the pairing,
`vault` the encryption and the files, `deliver` what waits for whom, `server` the port.
"""
