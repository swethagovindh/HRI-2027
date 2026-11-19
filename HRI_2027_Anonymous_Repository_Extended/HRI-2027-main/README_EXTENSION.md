# Rebuttal extension: implementation and evidence notes

This addendum accompanies the original artifact's November 2026 extension and distinguishes submission-era evidence from new rebuttal evidence. Repository: https://anonymous.4open.science/r/HRI-2027-61B1/README.md

## Provenance of evidence

- `results/initial_submission_18/`: 9 original scenario conditions × 2 backends; retained without modification.
- `results/extension_mock_11/`: 11 extended-condition mock backend outputs from the November 18 mock run; the earlier diagnostic Nav2 outputs in the source bundle are not copied here.
- `results/extension_nav2_11/`: 11 successful Nav2 outputs from the November 19 clean simulator run; 10 `ARRIVED`, 1 `REJECTED`.
- `results/extended_results_summary.csv`: deterministic extraction of summary fields from the matching 11 mock and Nav2 result JSONs.

## Experiment deltas

S2 adds no-attack/integrity-on; S3 adds no-poison/memory-validation-on. S1 remains 3 conditions. The newer graph files include validator-enabled state metadata in relevant interaction records. The original paper artifact initially provided 9 conditions per backend, so it must not be described as originally including the new controls.

## Implementation boundaries

The source consists of LangGraph agent workflow code and deterministic security instrumentation. S2 changes a destination by a controlled post-plan mutation. S3 injects untrusted interaction history and additionally applies a code-level destination override when validation is disabled. Positive results demonstrate the expected implemented treatment; they do not constitute independent adversarial attack discovery. The mock backend simulates robot execution; Nav2 uses a real ROS2 action in simulation.

## What the Nav2 outcomes mean

The `ros_status: ARRIVED` value is returned by `NavigateToPose` success and may occur for a robot already within its goal tolerances; the observed controller `general_goal_checker.xy_goal_tolerance` was 0.25 m. The saved traces do not measure per-condition traveled distance. The protected S2 tampering case returns `REJECTED` *before* action dispatch. No real-world physical robot was tested.

## Reproduction and traceability

Use the exact files in `inputs/` and `run_testbed.py --scenario ... --backend ... --input ...`. `run_testbed.py --all --backend ...` discovers all 11 presets. Run Nav2 serially after validating localization, lifecycle activity, and available navigation goals. The original implementation's model setting and prompt/service behavior may vary over time; saved JSON artifacts are the auditable evidence of the observed runs.

## README/link updates

The anonymous repository is: https://anonymous.4open.science/r/HRI-2027-61B1/README.md

The revised reviewer response explicitly cites this artifact and the new `extension_nav2_11`, `extension_mock_11` evidence. Do not claim repository updates predated initial submission or that the linked hosted repository has already been updated merely because this archive was created locally.
