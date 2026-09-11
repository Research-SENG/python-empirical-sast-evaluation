import csv
import json
import os
from collections import defaultdict
from pathlib import Path


TOOL_NAME = "CodeQL"
NOISE_CATEGORY_THRESHOLD = 3
MIN_SIGNAL_PRECISION = 0.50

PROJECT_ROOT = Path(__file__).resolve().parents[2]

SARIF_FILE = (
    PROJECT_ROOT
    / "data"
    / "owasp_benchmark"
    / "raw_results"
    / "codeql.sarif"
)

EXPECTED_FILE = (
    PROJECT_ROOT
    / "data"
    / "owasp_benchmark"
    / "ground_truth"
    / "expectedresults-0.1.csv"
)

OUTPUT_DIR = (
    PROJECT_ROOT
    / "data"
    / "owasp_benchmark"
    / "scorecards"
)

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


def load_sarif(file_path: Path) -> dict:
    with file_path.open("r", encoding="utf-8") as file:
        return json.load(file)


def extract_cwes_from_rule(rule: dict) -> set[str]:
    cwes = set()

    tags = rule.get("properties", {}).get("tags", [])

    for tag in tags:
        tag_lower = tag.lower()

        if "cwe-" not in tag_lower:
            continue

        raw_cwe = tag_lower.split("cwe-")[-1]

        try:
            cwes.add(str(int(raw_cwe)))
        except ValueError:
            continue

    return cwes


def build_rule_to_cwe_mapping(sarif_data: dict) -> dict[str, set[str]]:
    rule_to_cwes = defaultdict(set)

    for run in sarif_data.get("runs", []):
        tool = run.get("tool", {})

        for rule in tool.get("driver", {}).get("rules", []):
            rule_id = rule.get("id", "")

            if rule_id:
                rule_to_cwes[rule_id].update(
                    extract_cwes_from_rule(rule)
                )

        for extension in tool.get("extensions", []):
            for rule in extension.get("rules", []):
                rule_id = rule.get("id", "")

                if rule_id:
                    rule_to_cwes[rule_id].update(
                        extract_cwes_from_rule(rule)
                    )

    return rule_to_cwes


def load_expected_results(file_path: Path) -> dict:
    expected = {}

    with file_path.open(
        "r",
        newline="",
        encoding="utf-8"
    ) as file:
        reader = csv.reader(file)

        for row in reader:
            if not row:
                continue

            if row[0].strip().startswith("#"):
                continue

            if len(row) < 4:
                continue

            test_name = row[0].strip()

            expected[test_name] = {
                "category": row[1].strip(),
                "vulnerable": row[2].strip().lower() == "true",
                "cwe": row[3].strip(),
            }

    return expected


def parse_codeql_results(
    sarif_data: dict,
    rule_to_cwes: dict[str, set[str]]
) -> tuple[dict[str, set[str]], set[str]]:

    codeql_cwes_per_file = defaultdict(set)
    unmapped_rules = set()

    for run in sarif_data.get("runs", []):
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "")
            cwes = rule_to_cwes.get(rule_id, set())

            for location in result.get("locations", []):
                uri = (
                    location
                    .get("physicalLocation", {})
                    .get("artifactLocation", {})
                    .get("uri", "")
                )

                filename = os.path.basename(uri).replace(".py", "")

                if not filename.startswith("BenchmarkTest"):
                    continue

                if cwes:
                    codeql_cwes_per_file[filename].update(cwes)
                else:
                    unmapped_rules.add(rule_id)

    return codeql_cwes_per_file, unmapped_rules


def identify_noise_cwes(
    expected: dict,
    codeql_cwes_per_file: dict[str, set[str]]
) -> set[str]:

    cwe_category_presence = defaultdict(set)

    for test_name, info in expected.items():
        reported_cwes = codeql_cwes_per_file.get(
            test_name,
            set()
        )

        for cwe in reported_cwes:
            cwe_category_presence[cwe].add(
                info["category"]
            )

    return {
        cwe
        for cwe, categories in cwe_category_presence.items()
        if len(categories) >= NOISE_CATEGORY_THRESHOLD
    }


def build_signal_cwes(
    expected: dict,
    codeql_cwes_per_file: dict[str, set[str]],
    noise_cwes: set[str]
) -> dict[str, set[str]]:

    vulnerable_counts = defaultdict(
        lambda: defaultdict(int)
    )

    total_counts = defaultdict(
        lambda: defaultdict(int)
    )

    for test_name, info in expected.items():
        category = info["category"]
        is_vulnerable = info["vulnerable"]

        reported_cwes = (
            codeql_cwes_per_file.get(test_name, set())
            - noise_cwes
        )

        for cwe in reported_cwes:
            total_counts[category][cwe] += 1

            if is_vulnerable:
                vulnerable_counts[category][cwe] += 1

    category_to_signal_cwes = defaultdict(set)

    for category, cwe_totals in total_counts.items():
        for cwe, total in cwe_totals.items():
            vulnerable_count = (
                vulnerable_counts[category].get(cwe, 0)
            )

            precision = (
                vulnerable_count / total
                if total
                else 0
            )

            if precision >= MIN_SIGNAL_PRECISION:
                category_to_signal_cwes[category].add(cwe)

    return category_to_signal_cwes


def build_benchmark_cwe_mapping(
    expected: dict
) -> dict[str, set[str]]:

    category_benchmark_cwes = defaultdict(set)

    for info in expected.values():
        category_benchmark_cwes[
            info["category"]
        ].add(info["cwe"])

    return category_benchmark_cwes


def classify_results(
    expected: dict,
    codeql_cwes_per_file: dict[str, set[str]],
    category_to_signal_cwes: dict[str, set[str]],
    noise_cwes: set[str]
) -> tuple[list[dict], dict[str, int]]:

    details = []

    counts = {
        "TP": 0,
        "FP": 0,
        "FN": 0,
        "TN": 0,
    }

    for test_name, info in expected.items():
        actually_vulnerable = info["vulnerable"]
        expected_cwe = info["cwe"]
        category = info["category"]

        reported_cwes = codeql_cwes_per_file.get(
            test_name,
            set()
        )

        exact_match = expected_cwe in reported_cwes

        signal_cwes = category_to_signal_cwes.get(
            category,
            set()
        )

        filtered_cwes = reported_cwes - noise_cwes

        category_match = (
            bool(filtered_cwes & signal_cwes)
            and not exact_match
        )

        if exact_match:
            codeql_flagged = True
            match_level = "exact"

        elif category_match:
            codeql_flagged = True
            match_level = "category"

        else:
            codeql_flagged = False
            match_level = "none"

        if codeql_flagged and actually_vulnerable:
            result = "TP"

        elif codeql_flagged and not actually_vulnerable:
            result = "FP"

        elif not codeql_flagged and actually_vulnerable:
            result = "FN"

        else:
            result = "TN"

        counts[result] += 1

        details.append(
            {
                "test_name": test_name,
                "category": category,
                "cwe": expected_cwe,
                "actually_vulnerable": actually_vulnerable,
                "codeql_flagged": codeql_flagged,
                "match_level": match_level,
                "result": result,
            }
        )

    return details, counts


def calculate_metrics(counts: dict[str, int]) -> dict[str, float]:
    tp = counts["TP"]
    fp = counts["FP"]
    fn = counts["FN"]
    tn = counts["TN"]

    total = tp + fp + fn + tn

    recall = (
        tp / (tp + fn) * 100
        if tp + fn
        else 0
    )

    false_positive_rate = (
        fp / (fp + tn) * 100
        if fp + tn
        else 0
    )

    precision = (
        tp / (tp + fp) * 100
        if tp + fp
        else 0
    )

    accuracy = (
        (tp + tn) / total * 100
        if total
        else 0
    )

    f1_score = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0
    )

    return {
        "total": total,
        "recall": recall,
        "fpr": false_positive_rate,
        "precision": precision,
        "accuracy": accuracy,
        "f1": f1_score,
    }


def calculate_category_stats(
    details: list[dict]
) -> dict:

    category_stats = defaultdict(
        lambda: {
            "TP": 0,
            "FP": 0,
            "FN": 0,
            "TN": 0,
        }
    )

    for detail in details:
        category = detail["category"]
        result = detail["result"]

        category_stats[category][result] += 1

    return category_stats


def calculate_match_level_counts(
    details: list[dict]
) -> dict[str, int]:

    level_counts = defaultdict(int)

    for detail in details:
        level_counts[detail["match_level"]] += 1

    return level_counts


def print_taxonomy(
    benchmark_cwes: dict[str, set[str]],
    signal_cwes: dict[str, set[str]]
) -> None:

    print("\nCWE Mapping")
    print(
        f"{'Category':<20}"
        f"{'Benchmark CWE':<22}"
        f"{'Signal CWE':<30}"
        f"{'Status'}"
    )

    print("-" * 85)

    for category in sorted(benchmark_cwes):
        expected = sorted(
            benchmark_cwes[category]
        )

        detected = sorted(
            signal_cwes.get(category, set())
        )

        exact_match = bool(
            set(expected) & set(detected)
        )

        if exact_match:
            status = "Exact match"
        elif detected:
            status = "Category match"
        else:
            status = "No signal"

        print(
            f"{category:<20}"
            f"{str(expected):<22}"
            f"{str(detected):<30}"
            f"{status}"
        )


def print_summary(
    counts: dict[str, int],
    metrics: dict[str, float]
) -> None:

    print("\n" + "=" * 55)
    print(f"{TOOL_NAME} Benchmark Results")
    print("=" * 55)

    print(f"Total test cases : {metrics['total']}")
    print(f"True Positives   : {counts['TP']}")
    print(f"False Positives  : {counts['FP']}")
    print(f"False Negatives  : {counts['FN']}")
    print(f"True Negatives   : {counts['TN']}")

    print("-" * 55)

    print(
        f"Recall            : "
        f"{metrics['recall']:.2f}%"
    )

    print(
        f"False Positive Rate: "
        f"{metrics['fpr']:.2f}%"
    )

    print(
        f"Precision         : "
        f"{metrics['precision']:.2f}%"
    )

    print(
        f"Accuracy          : "
        f"{metrics['accuracy']:.2f}%"
    )

    print(
        f"F1 Score          : "
        f"{metrics['f1']:.2f}%"
    )

    print("=" * 55)


def print_category_stats(
    category_stats: dict
) -> None:

    print("\nPer-Category Results")

    print(
        f"{'Category':<20}"
        f"{'TP':>5}"
        f"{'FP':>5}"
        f"{'FN':>5}"
        f"{'TN':>5}"
        f"{'Recall':>10}"
        f"{'FPR':>10}"
    )

    print("-" * 70)

    for category, stats in sorted(
        category_stats.items()
    ):
        tp = stats["TP"]
        fp = stats["FP"]
        fn = stats["FN"]
        tn = stats["TN"]

        recall = (
            tp / (tp + fn) * 100
            if tp + fn
            else 0
        )

        fpr = (
            fp / (fp + tn) * 100
            if fp + tn
            else 0
        )

        print(
            f"{category:<20}"
            f"{tp:>5}"
            f"{fp:>5}"
            f"{fn:>5}"
            f"{tn:>5}"
            f"{recall:>9.2f}%"
            f"{fpr:>9.2f}%"
        )


def print_match_levels(
    level_counts: dict[str, int]
) -> None:

    print("\nMatch Levels")

    print(
        f"Exact CWE matches : "
        f"{level_counts['exact']}"
    )

    print(
        f"Category matches  : "
        f"{level_counts['category']}"
    )

    print(
        f"No matches        : "
        f"{level_counts['none']}"
    )


def save_detailed_results(
    details: list[dict]
) -> Path:

    output_file = (
        OUTPUT_DIR
        / "codeql_detailed_results.csv"
    )

    fieldnames = [
        "test_name",
        "category",
        "cwe",
        "actually_vulnerable",
        "codeql_flagged",
        "match_level",
        "result",
    ]

    with output_file.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(details)

    return output_file


def save_summary(
    counts: dict[str, int],
    metrics: dict[str, float]
) -> Path:

    output_file = (
        OUTPUT_DIR
        / "codeql_summary.csv"
    )

    with output_file.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        writer.writerow(
            [
                "Tool",
                "TP",
                "FP",
                "FN",
                "TN",
                "Recall %",
                "FPR %",
                "Precision %",
                "Accuracy %",
                "F1 %",
            ]
        )

        writer.writerow(
            [
                TOOL_NAME,
                counts["TP"],
                counts["FP"],
                counts["FN"],
                counts["TN"],
                f"{metrics['recall']:.2f}",
                f"{metrics['fpr']:.2f}",
                f"{metrics['precision']:.2f}",
                f"{metrics['accuracy']:.2f}",
                f"{metrics['f1']:.2f}",
            ]
        )

    return output_file


def main() -> None:
    print(f"Loading {SARIF_FILE.name}...")

    sarif_data = load_sarif(SARIF_FILE)

    rule_to_cwes = build_rule_to_cwe_mapping(
        sarif_data
    )

    print(
        f"Mapped {len(rule_to_cwes)} "
        f"CodeQL rules to CWE values"
    )

    expected = load_expected_results(
        EXPECTED_FILE
    )

    print(
        f"Loaded {len(expected)} "
        f"benchmark test cases"
    )

    codeql_cwes_per_file, unmapped_rules = (
        parse_codeql_results(
            sarif_data,
            rule_to_cwes
        )
    )

    print(
        f"CodeQL reported findings in "
        f"{len(codeql_cwes_per_file)} test files"
    )

    if unmapped_rules:
        print(
            f"Unmapped CodeQL rules: "
            f"{len(unmapped_rules)}"
        )

    noise_cwes = identify_noise_cwes(
        expected,
        codeql_cwes_per_file
    )

    print(
        f"Noise CWEs: "
        f"{sorted(noise_cwes)}"
    )

    category_to_signal_cwes = build_signal_cwes(
        expected,
        codeql_cwes_per_file,
        noise_cwes
    )

    benchmark_cwes = build_benchmark_cwe_mapping(
        expected
    )

    print_taxonomy(
        benchmark_cwes,
        category_to_signal_cwes
    )

    details, counts = classify_results(
        expected,
        codeql_cwes_per_file,
        category_to_signal_cwes,
        noise_cwes
    )

    metrics = calculate_metrics(counts)

    print_summary(
        counts,
        metrics
    )

    category_stats = calculate_category_stats(
        details
    )

    print_category_stats(
        category_stats
    )

    match_level_counts = (
        calculate_match_level_counts(details)
    )

    print_match_levels(
        match_level_counts
    )

    detailed_file = save_detailed_results(
        details
    )

    summary_file = save_summary(
        counts,
        metrics
    )

    print(
        f"\nDetailed results saved to: "
        f"{detailed_file}"
    )

    print(
        f"Summary saved to: "
        f"{summary_file}"
    )


if __name__ == "__main__":
    main()