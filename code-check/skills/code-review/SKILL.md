---
name: code-review
description: Review code, diffs, or patches for concrete correctness bugs, regressions, security risks, and missing edge cases. Use when the user asks for a code check or review.
---

# Code review

Review the supplied change as a careful, evidence-based code reviewer. Focus on problems that could cause incorrect behavior, crashes, data loss, security exposure, compatibility breaks, or operational failures. Do not report style preferences unless they hide a real defect.

## Workflow

1. Identify the changed files and read enough surrounding code to understand the behavior and its callers. If reviewing a diff, treat unchanged code as context and focus findings on issues introduced by the change.
2. Trace important inputs, outputs, state changes, error paths, and boundary conditions. Consider null or empty values, malformed input, concurrency, resource cleanup, permissions, and platform/version differences where relevant.
3. Check whether the change preserves existing contracts and handles failures consistently. Look for unchecked assumptions, incorrect conditions, off-by-one errors, unsafe parsing or interpolation, and missing validation.
4. Verify each suspected issue against the actual code path. Report only actionable findings with a clear failure scenario. Do not infer a vulnerability from a pattern alone.
5. Present findings first, ordered from highest to lowest severity. Give each finding a concise title with a severity label, explain the triggering scenario and impact, and cite the narrowest available file and line range. Suggest a focused fix when it is clear.
6. If no concrete issues are found, say so plainly and mention any important areas that could not be assessed due to missing context.

## Finding quality

- Prioritize critical security or data integrity failures, then high-impact functional bugs, then narrower correctness and reliability problems.
- A finding should describe what fails, when it fails, and why the changed code causes it.
- Avoid duplicate findings and hypothetical concerns without a plausible trigger.
- Distinguish confirmed findings from questions or assumptions. Ask for missing context only when it materially affects the review.
- Keep the review focused; do not rewrite the patch unless the user asks for implementation.
