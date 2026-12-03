"""Discovery helpers that turn real systems into inventory entries.

Implemented: local certificate files (``certs``) and live TLS probing (``tls``).
Planned: testssl.sh JSON import, crt.sh / CT-log lookup, SSH and IKE probing.
Every scanner returns plain inventory dicts, so output can be reviewed and
merged into ``manual_input.yaml`` before assessment.
"""
