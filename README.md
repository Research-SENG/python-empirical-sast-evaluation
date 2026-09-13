# python-empirical-sast-evaluation

This repository evaluates the vulnerability-detection capability of four Static Application Security Testing (SAST) tools for Python code:

- CodeQL
- Semgrep Community Edition (CE)
- Semgrep AppSec
- Snyk Code

The evaluation is organized into two phases. **Phase 1** uses the OWASP Benchmark, where the expected vulnerability labels are available and quantitative comparison is possible. **Phase 2** extends the study to real-world Python projects, where project selection, scan outputs, and vulnerability labels must be documented before metrics can be calculated.

## Evaluation Structure

### Phase 1: OWASP Benchmark Evaluation

Phase 1 is the controlled benchmark experiment. It measures how accurately each SAST tool detects deliberately planted vulnerabilities in the OWASP Benchmark for Python. Because the benchmark provides ground-truth labels, the results can be evaluated consistently across tools.

#### Objective

The objective of Phase 1 is to compare the detection performance of CodeQL, Semgrep CE, Semgrep AppSec, and Snyk Code under a common dataset and scoring procedure. The phase focuses on both vulnerability detection and unwanted findings, rather than reporting only the number of alerts produced by each tool.

#### Dataset and ground truth

The benchmark ground truth is stored in `data/owasp_benchmark/ground_truth/expectedresults-0.1.csv`. It contains 1,230 benchmark cases with the expected vulnerable/non-vulnerable status and vulnerability category/CWE information. The benchmark cases are the controlled test subjects for this phase; they are not production applications.

#### Tool execution

Each tool is run against the same benchmark source tree using its own supported workflow:

- **CodeQL** uses the Python `security-and-quality` query suite with `build-mode: none`.
- **Semgrep CE** uses the `p/python` ruleset.
- **Semgrep AppSec** uses `semgrep ci` and requires a Semgrep AppSec token.
- **Snyk Code** uses `snyk code test` and requires a Snyk token.

The corresponding execution records are in `data/workflow files/`. They capture the tool setup, command, version information, scan duration, and SARIF artifact handling. The raw scan results are stored in `data/owasp_benchmark/raw_results/`:

- `codeql.sarif`
- `semgrep_ce.sarif`
- `semgrep_appsec.sarif`
- `snyk_code.sarif`

#### Analysis procedure

The scripts in `scripts/owasp/` analyze one tool's SARIF output at a time. The common procedure is:

1. Load the tool-specific SARIF file and the OWASP ground-truth CSV.
2. Restrict findings to benchmark test cases whose file names begin with `BenchmarkTest`.
3. Map reported rules and tool metadata to CWE identifiers where possible.
4. Identify noisy CWE signals that occur across at least three benchmark categories.
5. Treat a category-level CWE signal as meaningful when it reaches at least 50% precision among the vulnerable cases in that category.
6. Classify each benchmark case as an exact CWE match, a category match, or no match.
7. Calculate the confusion-matrix counts and derived metrics.
8. Write detailed case-level results and aggregate summaries to `data/owasp_benchmark/scorecards/`.

#### Metrics

Phase 1 reports true positives (TP), false positives (FP), false negatives (FN), and true negatives (TN). From these counts, the analysis calculates:

- Recall, or the proportion of vulnerable cases detected
- Precision, or the proportion of reported positive cases that are relevant
- False-positive rate
- Accuracy
- F1 score

The scorecards preserve both detailed findings and tool-level summaries so that aggregate metrics can be traced back to individual benchmark cases.

#### Interpretation and limitations

The OWASP Benchmark is useful for controlled comparison because its expected results are known. However, it contains synthetic, deliberately constructed test cases and therefore does not represent the full diversity, architecture, coding style, or dependency usage of production software. Phase 1 results should consequently be interpreted as benchmark performance, not as a direct estimate of performance on every real-world Python project.

### Phase 2: Real-World Project Evaluation

Phase 2 applies the same four SAST tools to selected real-world Python projects. Its purpose is to test whether the observations from the controlled benchmark remain useful when projects have natural development histories, larger dependency graphs, varied architectures, and vulnerabilities that are not uniformly planted.

#### Objective

The objective of Phase 2 is to evaluate tool behavior in realistic project conditions and to compare findings against a documented vulnerability reference set. This phase should examine not only whether a tool reports an issue, but also whether the issue can be linked to a known vulnerability, affected file, location, CWE, and project version.

#### Required study inputs

For every selected project, the study should record:

- Repository name and source URL
- Commit, tag, or release version scanned
- Programming language and project scope
- Tool versions and configuration files
- Scan date and execution status
- Raw SARIF output from each tool
- A project manifest describing the scan and its provenance
- A vulnerability dataset containing the reference vulnerabilities and their labels

The repository provides the following locations for these Phase 2 artifacts:

- `data/realworld/raw_results/` for raw tool outputs
- `data/realworld/repo_manifest/` for project and scan metadata
- `data/realworld/vulnerability_dataset/` for validated vulnerability references and labels

#### Recommended analysis procedure

Phase 2 should use the same broad reporting principles as Phase 1 while adapting the matching process to real-world evidence:

1. Select projects using explicit inclusion and exclusion criteria.
2. Freeze the exact repository revision to be scanned.
3. Run all four tools with recorded versions and configurations.
4. Preserve the unmodified SARIF output for reproducibility.
5. Normalize findings by project, file, location, rule, and CWE where available.
6. Match findings to the vulnerability reference set using documented evidence and a defined matching policy.
7. Review ambiguous findings and record whether the match is confirmed, probable, or unsupported.
8. Calculate project-level and cross-project metrics only when reliable reference labels are available.
9. Report unlabeled or disputed findings separately instead of treating them automatically as false positives.

Unlike Phase 1, a real-world scan cannot be scored responsibly from tool output alone. A finding that is not present in the reference dataset is not automatically a false positive, because the reference dataset may be incomplete. Likewise, a vulnerability must be tied to the scanned revision before it can be counted as a true positive or false negative.

#### Current status

Phase 1 contains raw scan results, ground truth, analysis scripts, and scorecards. Phase 2 currently contains the designated artifact directories but does not yet contain documented real-world scan outputs, repository manifests, or a validated vulnerability dataset. Therefore, this repository does not currently claim real-world precision, recall, or cross-tool performance results.

## Repository Layout

- `data/owasp_benchmark/`: Phase 1 ground truth, raw SARIF results, and scorecards
- `data/realworld/`: Phase 2 project manifests, raw results, and vulnerability references
- `data/workflow files/`: tool execution workflows
- `scripts/owasp/`: Phase 1 analysis scripts
- `results/`: consolidated metrics, tables, and figures
