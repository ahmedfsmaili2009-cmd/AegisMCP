# Model card • Post-capture triage

**Intended use** — Compare the number of labelled malicious flows a human can review with limited seats. Academic practice only. No live blocking, autonomous response, calibrated probability estimates or claims about future intrusions.

## Frozen baseline

Only training captures 8 and 20 enter fit. The numeric allowlist is duration, orig_bytes, resp_bytes, orig_pkts and resp_pkts. Categorical inputs are proto, service and conn_state. Numeric medians, scaling, category dictionaries and PCA are learned inside training pipelines. Missing categories are explicit and unseen categories map to an all-zero group. Scores are predict_proba for class 1, used only to order observations.

- LR uses StandardScaler and balanced LogisticRegression up to 1,000 iterations.
- RF uses the same preprocessing and a balanced 60-tree RandomForestClassifier, minimum leaf 3, one job, seed 42.
- MLP applies log1p to nonnegative imputed numeric inputs before scaling. Dense one-hot inputs join before 95% PCA using full SVD. The network uses layers 24 and 12, batch 128, limit 100, early stopping, validation fraction 0.15 and seed 42. PCA kept 4 dimensions in the reference. Early stopping validation is internal to the MLP after preprocessing the training set. It is not a new capture-level validation. Compare the entire pipeline, not a causal effect of PCA.

No adjustment was based on final scores. Rows of the same pattern can occur in both captures. No training convergence warnings in the reference. Re-evaluate on newly held-out captures before changing parameters. Seeds of NumPy ranking and scikit-learn estimators are explicit. Platform and floating-point differences may affect close ranks.

## Evaluation

For each capture use descending score and an independent tie key from NumPy default_rng(100+capture_id).permutation(N). Reuse that key across models and views. K=min(requested,N). H counts positive labels in the first K. Precision=H/K, recall=H/P, F1=2H/(P+K), TP=H, FP=K−H, FN=P−H, TN=N−P−K+H. Random expectation=KP/N. Capacity misses=max(0,P−K). Ranking misses=min(P,K)−H. The sum equals FN. At the boundary, add to hits strictly above the cutoff either the minimum or maximum possible positives among tied rows fitting the remaining seats.

AUC and ROC use full scores. Undefined measures use null and a reason in the API. CSV uses blank cells plus unavailable. No labels means no performance estimates. A fixed mask replaces both byte columns with missing values at inference, followed by training medians. Permutation importance on original held-out captures uses AUC decrease with three permutations and seed 512. Correlated fields complicate interpretation. See [scikit-learn guidance](https://scikit-learn.org/stable/modules/permutation_importance.html).

## Review and boundaries

The largest rank spread in the union of top-K lists is chosen before looking at truth. Ties use the earliest row. The first missed malicious flow in each model order is retained as a retrospective example. The review list itself uses ranks only, never that missed-positive selection. The reader accepts a single run snapshot, bounded capture, condition, model and budget. It opens SQLite read-only. The investigator, outside the tools, owns a separate audit ledger. No SQL, path, secret or URL is accepted by the tools. Disclosure is granted by the host per ID. The standalone HTML simulates the human step in memory and is not a secure examination platform. [Official MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk).
