# Frozen Baseline & Legacy Artifacts

Starting with **AegisMCP Desktop 1.3.2**, the shipped application, UI, reports, previews, CLI output, and active documentation are **English LTR only**.

The three frozen v1.0.0 scientific baseline files below contain historical Arabic presentation text. They remain **byte-identical** to preserve scientific reproducibility and checksum continuity (`git diff baseline -- <frozen>` must remain empty):

- `Preview.html` (historical frozen bilingual baseline preview; **not** shipped in `AegisMCP-1.3.2-win64.zip`, which ships `Preview_EN.html` only)
- `RESULTS.md` (frozen v1.0.0 reference results narrative)
- `DATA_CARD.md` (frozen v1.0.0 dataset card)

Superseded non-frozen Arabic/bilingual docs, previews, screenshots, and earlier test reports (`1.0–1.3.1`) have been moved under `legacy/` and are excluded from both distributable archives.
