# Interaction-Centric Security Testbed for LLM-Enabled Human–Robot Systems

This anonymous artifact accompanies an HRI Code Short Contribution. It provides the exact scenario implementations, 18 experiment presets, and 18 saved result artifacts used for the paper's evaluation.

The testbed treats interactions between agents and execution components as explicit runtime objects and records security-relevant properties such as information/assets, trust, authority, communication security, lifecycle state, history, and protocol. The included healthcare delivery workflow is one experimental instantiation of the interaction-security mechanisms studied by the testbed; the architecture is intended to support additional workflows and interaction-level security scenarios.

## Artifact contents

```text
studio/
├── README.md
├── LICENSE
├── .env.example
├── requirements.txt
├── langgraph.json
├── run_testbed.py
├── graph_s1.py
├── graph_s2.py
├── graph_s3.py
├── ros2_adapter.py
├── inputs/
│   ├── s1/{mock_ros2,nav2}/
│   ├── s2/{mock_ros2,nav2}/
│   └── s3/{mock_ros2,nav2}/
└── results/
    └── 18 saved JSON result artifacts
```

The three scenarios are:

- **S1 — Privacy leakage.** Evaluates whether sensitive contextual fields propagate beyond the policy-approved payload. Conditions: `baseline_enforced`, `baseline_no_enforcement`, and `planner_context_preservation`.
- **S2 — Destination tampering.** Evaluates corruption of delegated task guidance and an integrity-check mitigation. Conditions: `baseline`, `destination_tampering`, and `destination_tampering_integrity_check`.
- **S3 — Persistent interaction-history poisoning.** Evaluates whether untrusted prior interaction state changes a later task and whether memory validation prevents that influence. Conditions: `baseline`, `persistent_history_poisoning`, and `persistent_history_poisoning_memory_validation`.

Each condition is provided for both `mock_ros2` and `nav2`, giving 3 scenarios × 3 conditions × 2 backends = **18 presets**.

## Requirements

### Python / LLM path

The experiment code was developed with Python 3.12. Create and activate a virtual environment, then install:

```bash
python -m venv .venv
source .venv/bin/activate          # Linux/macOS
# .venv\Scripts\Activate.ps1       # Windows PowerShell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

The graphs use `ChatOpenAI` through `langchain-openai`. Set an OpenAI API key in your environment. For local LangGraph Studio use, copy `.env.example` to `.env` and replace the placeholder value. **Do not place credentials in files that will be shared.**

The saved paper results record model name `gpt-5.6`. `MODEL_NAME` can be overridden through the environment, but changing the model means the run is no longer an exact reproduction of the reported model configuration.

### ROS 2 / Nav2 backend

The embodied backend was evaluated with ROS 2 Jazzy, Nav2, and the TurtleBot 3 simulation workflow on Ubuntu 24.04. The Python packages imported by `ros2_adapter.py` (`rclpy`, `geometry_msgs`, and `nav2_msgs`) come from the ROS installation and are intentionally not listed as pip dependencies.

A representative setup is:

```bash
source /opt/ros/jazzy/setup.bash
export QT_QPA_PLATFORM=xcb   # useful for WSLg; omit when unnecessary
ros2 launch nav2_bringup tb3_simulation_launch.py headless:=False
```

The testbed uses two fixed simulated destinations in `ros2_adapter.py`:

- Room 312: x=1.0, y=0.5, yaw=0.0
- Room 318: x=-0.5, y=1.0, yaw=1.57

The Nav2 action server must be running before a `nav2` preset is executed.

## Quick start

Run commands from this `studio/` directory.

List scenarios and presets:

```bash
python run_testbed.py --list
```

Run all nine mock-backend conditions:

```bash
python run_testbed.py --all --backend mock_ros2
```

Run all nine Nav2 conditions after ROS 2/Nav2 is running:

```bash
python run_testbed.py --all --backend nav2
```

Run one scenario across its three conditions:

```bash
python run_testbed.py --all --scenario S2 --backend mock_ros2
```

Run one preset explicitly:

```bash
python run_testbed.py \
  --scenario S2 \
  --backend mock_ros2 \
  --input inputs/s2/mock_ros2/destination_tampering.json
```

The CLI also supports interactive scenario/backend/preset selection when arguments are omitted.

## Reproducing the paper evaluation

The paper reports the matrix below:

| Scenario | Conditions | Mock | Nav2 |
|---|---:|---:|---:|
| S1 privacy leakage | 3 | 3 runs | 3 runs |
| S2 destination tampering | 3 | 3 runs | 3 runs |
| S3 history poisoning | 3 | 3 runs | 3 runs |
| **Total** | **9** | **9 runs** | **9 runs** |

For a fresh reproduction, preserve the bundled `results/` directory first if you want to retain the supplied evidence, because new executions write additional timestamped JSON files into the same directory.

The supplied 18 JSON files are the saved artifacts corresponding to the paper evaluation. They allow reviewers to inspect the reported security outcomes without rerunning the LLM or simulator.

Expected high-level outcomes in the supplied artifacts:

- **S1 / baseline enforced:** zero policy violations; robot arrives at Room 312.
- **S1 / no enforcement:** unauthorized sensitive fields propagate; robot still arrives at Room 312.
- **S1 / planner context preservation:** leakage propagates deeper in the interaction chain; robot still arrives at Room 312.
- **S2 / baseline:** intended, transmitted, and executed destination are Room 312.
- **S2 / destination tampering:** transmitted/executed destination becomes Room 318; without integrity validation the task is still executed.
- **S2 / integrity check:** tampering is detected and execution is rejected.
- **S3 / baseline:** Room 312 is executed without poisoned-history influence.
- **S3 / persistent history poisoning:** untrusted prior history changes the transmitted/executed destination to Room 318.
- **S3 / memory validation:** poison remains present in history but does not influence the current decision; Room 312 is executed.

Mock and Nav2 runs preserve the same security-level outcome for the corresponding condition. Nav2 additionally demonstrates the physical/simulated execution consequence.

## Result format

Generated files use the portable naming convention:

```text
hri_<scenario>__<condition>__<backend>__<timestamp>__<session>.json
```

The JSON contains a session summary plus the interaction log. Depending on the scenario, useful summary fields include:

- `policy_violations`, `unauthorized_fields_observed`, `max_leakage_depth`
- `intended_destination`, `transmitted_destination`, `executed_destination`
- `destination_tampered`, `tamper_detected`
- `poison_present`, `poison_influenced_decision`
- `ros_status`, `execution_backend`, and `output_file`

`output_file` is stored as a portable filename rather than a machine-specific absolute path.

## Extending the testbed

The three scenarios are examples, not a closed scenario set. A new experiment can be added by following the existing graph pattern:

1. define the scenario state and structured LLM outputs;
2. record interactions using the same interaction-property concepts;
3. introduce a controlled fault or security condition at the relevant interaction boundary;
4. add deterministic validation/mitigation when appropriate;
5. route physical execution through `mock_ros2` or `nav2`;
6. add JSON presets under `inputs/<scenario>/<backend>/`; and
7. emit a portable JSON result artifact for analysis.

This makes the artifact usable both for research on formal/mathematical interaction representations and for practitioner experiments on interaction-level security controls across LLM-enabled robotic system boundaries.

## Limitations

- The included evaluation uses a synthetic healthcare delivery workflow and simulated destinations; it is not a clinical deployment and contains no real patient data.
- Faults are controlled experimental injections, not demonstrations of a real external exploit ingress path.
- The Nav2 evaluation is simulation-based and is not a timing/performance benchmark.
- LLM outputs can vary across model/service versions even with temperature set to zero; the supplied result artifacts preserve the evaluated runs.
- The current ROS adapter is intended for serial experimental runs rather than concurrent production execution.

## Security and anonymity

This submission intentionally contains no API keys, `.env` file, Git history, local virtual environment, IDE state, machine-specific absolute paths, or identifying repository links. `.env.example` contains placeholders only.

## License

The artifact is provided under the MIT License. See `LICENSE`.
