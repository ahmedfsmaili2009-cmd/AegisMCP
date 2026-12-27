# Data card • IoT-23
Garcia, S., Parmisano, A., & Erquiaga, M. J. (2020). IoT-23, version 1.0.0, Stratosphere Laboratory, CTU. [Zenodo record](https://doi.org/10.5281/zenodo.4743746) · [dataset description](https://www.stratosphereips.org/datasets-iot23) · [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Adaptations include filtering, categorical normalization, within-capture pseudonyms, feature selection, scoring, masks and aggregation. No endorsement implied.

| Capture | Split | Rows | Malicious | Benign | Missing duration / each byte field | Missing service |
|---|---|---:|---:|---:|---:|---:|
|8|Train|10403|8222|2181|6185|10403|
|20|Train|3209|16|3193|885|2617|
|21|Test|3286|14|3272|1161|1362|
|44|Test|237|26|211|81|226|

Only the four named conn.log.labeled files are fetched over HTTPS, limited to 2,500,000 bytes each. Exact URLs and SHA-256 are in data/manifest.json. No executable samples or raw captures. The parser checks the ordered #fields schema, binary labels, record width and counts. Training excludes labels, detailed labels, timestamps, addresses, ports, UIDs, filenames and capture ID. Category dashes are explicit missing categories. Median imputation touches numeric inputs only. Missing masks and original counts remain available for analysis, outside the estimator inputs.

التداخل هنا مطابقة حرفية لمتجه الخصائص الثماني بعد توحيد رموز المفقود وقبل التحويلات. من السجل 21 تطابق 2,251 من 3,286 صفًا (68.50%) مع متجه في التدريب، و185 من 952 نمطًا فريدًا. في السجل 44 تطابق 143 من 237 (60.34%) و51 من 142 نمطًا فريدًا. يُعاد الحساب بـ `python -I -B tests/pattern_audit.py`. نتائج التقسيم حسب الوسم في docs/pattern_audit.csv. السجلان 20 و21 من عائلة واحدة وفق خطة التجربة. البيانات تاريخية ومحدودة ولا تمثل شبكات الحاضر.

Private run outputs retain the eight fields, local row numbers, derived rankings and answer keys. A learner's free text stays in page memory. Clear decisions before screen sharing. The public file contains aggregates, coarse curves, run metadata, call references and two hand-written synthetic examples only. No original rows, account data, SQLite, secrets, local paths or user notes are embedded. Avoid distributing the private copy. No formal differential privacy claim.
