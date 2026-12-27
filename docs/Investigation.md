# Deterministic Investigation Summary
Run `20261226T064430Z-2be5c3` - Capture 44 - original - RF - Budget K=20 - MCP in-memory

- Observed 18 of 26 labelled malicious flows inside top-20. Missed: 6 capacity-limited and 2 ranking-limited. [20261226T064430Z-2be5c3/44/original/RF/20/compare_models]
- Masking byte fields changed hits by +1 relative to original on this capture. [20261226T064430Z-2be5c3/44/original/RF/20/missing_fields]
- Review queue starts with pseudonym `C44-0002`. Inspect missing fields manually before deciding. [20261226T064430Z-2be5c3/44/original/RF/20/review_plan] [20261226T064430Z-2be5c3/44/original/RF/20/evidence_row]
- Permutation importance measures global capture AUC change, not individual alert causation. [20261226T064430Z-2be5c3/44/original/RF/20/explain_model]

No host context or independent incident proof is available. MITRE ATT&CK mapping is unverified. No automated action is taken.
