"""Discovery helpers that turn real systems into inventory entries.

Implemented: local certificate files (``certs``), live TLS probing incl. SMTP STARTTLS (``tls``),
SSH algorithm lists (``ssh``), IKEv2 ML-KEM support (``ike``) and outside-in discovery of a whole
domain from Certificate Transparency and DNS (``domain``). Planned: testssl.sh JSON import.
Every scanner returns plain inventory dicts, so output can be reviewed and merged before assessment.
"""
