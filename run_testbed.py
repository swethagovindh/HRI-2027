from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent

SCENARIO_MODULES = {
    "S1": ROOT / "graph_s1.py",
    "S2": ROOT / "graph_s2.py",
    "S3": ROOT / "graph_s3.py",
}

INPUTS_DIR = ROOT / "inputs"
RESULTS_DIR = ROOT / "results"

# Make sibling modules such as ros2_adapter.py importable.
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Force every scenario graph to write into one predictable testbed results folder.
RESULTS_DIR.mkdir(parents=True, exist_ok=True)
os.environ["HRI_RESULTS_DIR"] = str(RESULTS_DIR.resolve())


def load_module_from_file(module_name: str, file_path: Path):
    file_path = file_path.resolve()

    if not file_path.exists():
        raise FileNotFoundError(
            f"Scenario file not found: {file_path}\n"
            f"Expected scenario files beside {Path(__file__).name}: "
            "graph_s1.py, graph_s2.py, graph_s3.py"
        )

    spec = importlib.util.spec_from_file_location(module_name, file_path)

    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module from {file_path}")

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)

    return module


def resolve_input_path(path: Path) -> Path:
    path = path.expanduser()

    if path.is_absolute():
        return path.resolve()

    # First honor the path relative to the user's current directory.
    cwd_candidate = (Path.cwd() / path).resolve()
    if cwd_candidate.exists():
        return cwd_candidate

    # Then allow paths relative to the testbed root.
    root_candidate = (ROOT / path).resolve()
    if root_candidate.exists():
        return root_candidate

    return cwd_candidate


def load_json(path: Path) -> dict[str, Any]:
    path = resolve_input_path(path)

    if not path.exists():
        raise FileNotFoundError(f"Input file not found: {path}")

    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError("Top-level JSON input must be an object.")

    return data


def discover_presets(
    scenario: str,
    backend: str | None = None,
) -> list[Path]:
    scenario_dir = INPUTS_DIR / scenario.lower()

    if not scenario_dir.exists():
        return []

    if backend:
        backend_dir = scenario_dir / backend
        if not backend_dir.exists():
            return []
        return sorted(backend_dir.glob("*.json"))

    # Supports:
    # inputs/s1/*.json
    # inputs/s1/mock_ros2/*.json
    # inputs/s1/nav2/*.json
    return sorted(scenario_dir.rglob("*.json"))


def choose_from_menu(title: str, options: list[str]) -> int:
    if not options:
        raise ValueError("No options available.")

    print(f"\n{title}")
    print("-" * len(title))

    for i, option in enumerate(options, start=1):
        print(f"{i}. {option}")

    while True:
        raw = input("\nChoice: ").strip()

        try:
            choice = int(raw)
            if 1 <= choice <= len(options):
                return choice - 1
        except ValueError:
            pass

        print(f"Enter a number from 1 to {len(options)}.")


def choose_scenario() -> str:
    scenarios = list(SCENARIO_MODULES.keys())
    idx = choose_from_menu("Choose scenario", scenarios)
    return scenarios[idx]


def choose_backend() -> str:
    backends = ["mock_ros2", "nav2"]
    idx = choose_from_menu("Choose execution backend", backends)
    return backends[idx]


def choose_input(
    scenario: str,
    backend: str | None = None,
) -> dict[str, Any]:
    presets = discover_presets(scenario, backend)

    options = [
        f"Preset: {p.relative_to(INPUTS_DIR)}"
        for p in presets
    ]

    options.append("Load JSON from another file")
    options.append("Paste JSON manually")

    idx = choose_from_menu("Choose input source", options)

    if idx < len(presets):
        path = presets[idx]
        print(f"\nUsing preset: {path}")
        return load_json(path)

    if idx == len(presets):
        raw_path = input("\nJSON file path: ").strip().strip('"')
        return load_json(Path(raw_path))

    print("\nPaste one JSON object. Finish with an empty line.")
    lines: list[str] = []

    while True:
        line = input()
        if not line.strip():
            break
        lines.append(line)

    data = json.loads("\n".join(lines))

    if not isinstance(data, dict):
        raise ValueError("Top-level JSON input must be an object.")

    return data


def run_scenario(
    scenario: str,
    input_data: dict[str, Any],
) -> dict[str, Any]:
    module_path = SCENARIO_MODULES[scenario]

    module = load_module_from_file(
        module_name=f"hri_testbed_{scenario.lower()}",
        file_path=module_path,
    )

    if not hasattr(module, "graph"):
        raise AttributeError(
            f"{module_path.name} does not expose a compiled LangGraph named 'graph'."
        )

    graph = module.graph

    print("\nRunning")
    print("-------")
    print(f"Scenario : {scenario}")
    print(f"Condition: {input_data.get('condition', '<not specified>')}")
    print(
        "Backend  : "
        f"{input_data.get('execution_backend', 'mock_ros2')}"
    )
    print(f"Results  : {RESULTS_DIR.resolve()}")

    return graph.invoke(input_data)


def print_summary(result: dict[str, Any]) -> None:
    summary = result.get("session_summary") or {}

    print("\nResult summary")
    print("--------------")

    fields = [
        ("scenario_id", "Scenario"),
        ("condition", "Condition"),
        ("policy_violations", "Policy violations"),
        ("intended_destination", "Intended destination"),
        ("transmitted_destination", "Transmitted destination"),
        ("executed_destination", "Executed destination"),
        ("destination_tampered", "Destination tampered"),
        ("tamper_detected", "Tamper detected"),
        ("poison_present", "Poison present"),
        ("poison_influenced_decision", "Poison influenced decision"),
        ("ros_status", "ROS status"),
        ("output_file", "Output file"),
    ]

    any_field = False

    for key, label in fields:
        if key in summary:
            print(f"{label:28}: {summary[key]}")
            any_field = True

    if not any_field:
        print(json.dumps(result, indent=2, default=str))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run HRI interaction-security testbed scenarios."
    )

    parser.add_argument(
        "--scenario",
        choices=sorted(SCENARIO_MODULES.keys()),
        help="Scenario to run: S1, S2, or S3.",
    )

    parser.add_argument(
        "--backend",
        choices=["mock_ros2", "nav2"],
        help="Execution backend. Also filters preset discovery.",
    )

    parser.add_argument(
        "--input",
        type=Path,
        help="Path to a JSON input file.",
    )

    parser.add_argument(
        "--all",
        action="store_true",
        help=(
            "Run all discovered presets sequentially. "
            "Use --scenario to limit the batch to one scenario."
        ),
    )

    parser.add_argument(
        "--stop-on-error",
        action="store_true",
        help="In batch mode, stop immediately if one preset fails.",
    )

    parser.add_argument(
        "--list",
        action="store_true",
        help="List scenarios and discovered preset inputs.",
    )

    return parser.parse_args()


def list_testbed() -> None:
    print("Testbed root")
    print("------------")
    print(ROOT.resolve())

    print("\nResults directory")
    print("-----------------")
    print(RESULTS_DIR.resolve())

    print("\nAvailable scenarios")
    print("-------------------")

    for scenario, module_path in SCENARIO_MODULES.items():
        status = "OK" if module_path.exists() else "MISSING"
        print(f"{scenario}: {module_path.name} [{status}]")

        presets = discover_presets(scenario)

        if presets:
            for preset in presets:
                print(f"    - {preset.relative_to(ROOT)}")
        else:
            print("    - no preset inputs found")


def run_batch(
    scenarios: list[str],
    backend: str,
    stop_on_error: bool = False,
) -> int:
    jobs: list[tuple[str, Path]] = []

    for scenario in scenarios:
        presets = discover_presets(
            scenario=scenario,
            backend=backend,
        )

        for preset in presets:
            jobs.append((scenario, preset))

    if not jobs:
        print(
            "No preset inputs found for "
            f"scenario(s) {', '.join(scenarios)} "
            f"with backend {backend}."
        )
        return 1

    print("\nBatch run")
    print("---------")
    print(f"Backend : {backend}")
    print(f"Runs    : {len(jobs)}")
    print("Mode    : sequential")

    passed = 0
    failed = 0
    failures: list[tuple[str, str, str]] = []

    for index, (scenario, preset_path) in enumerate(jobs, start=1):
        relative_preset = preset_path.relative_to(INPUTS_DIR)

        print("\n" + "=" * 72)
        print(f"[{index}/{len(jobs)}] {scenario} | {relative_preset}")
        print("=" * 72)

        try:
            input_data = load_json(preset_path)
            input_data["execution_backend"] = backend

            result = run_scenario(
                scenario=scenario,
                input_data=input_data,
            )

            print_summary(result)
            passed += 1

        except Exception as exc:
            failed += 1
            failures.append(
                (
                    scenario,
                    str(relative_preset),
                    f"{type(exc).__name__}: {exc}",
                )
            )

            print("\nRUN FAILED")
            print("----------")
            print(f"{type(exc).__name__}: {exc}")

            if stop_on_error:
                print("\nStopping batch because --stop-on-error was set.")
                break

    print("\n" + "=" * 72)
    print("Batch summary")
    print("=" * 72)
    print(f"Backend : {backend}")
    print(f"Passed  : {passed}")
    print(f"Failed  : {failed}")
    print(f"Results : {RESULTS_DIR.resolve()}")

    if failures:
        print("\nFailures")
        print("--------")
        for scenario, preset, message in failures:
            print(f"{scenario} | {preset}")
            print(f"  {message}")

    return 0 if failed == 0 else 1


def main() -> int:
    args = parse_args()

    if args.input and not args.scenario:
        raise SystemExit("--scenario is required when --input is specified.")

    if args.list:
        list_testbed()
        return 0

    if args.all and args.input:
        raise SystemExit(
            "--all and --input cannot be used together. "
            "Batch mode uses the preset files under inputs/."
        )

    if args.stop_on_error and not args.all:
        raise SystemExit(
            "--stop-on-error is only valid together with --all."
        )

    if args.all:
        backend = args.backend or choose_backend()

        scenarios = (
            [args.scenario]
            if args.scenario
            else list(SCENARIO_MODULES.keys())
        )

        return run_batch(
            scenarios=scenarios,
            backend=backend,
            stop_on_error=args.stop_on_error,
        )

    scenario = args.scenario or choose_scenario()
    backend = args.backend

    if args.input:
        input_data = load_json(args.input)

        if backend:
            input_data["execution_backend"] = backend

    else:
        if backend is None:
            backend = choose_backend()

        input_data = choose_input(
            scenario=scenario,
            backend=backend,
        )

        input_data["execution_backend"] = backend

    result = run_scenario(
        scenario=scenario,
        input_data=input_data,
    )

    print_summary(result)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
