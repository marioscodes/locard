`split-table.json` freezes which benign / ai-no-agent family is in fit, tune or report, so a new family cannot shift the others (E144).
From `edr/`, with labeled recordings in `edr/recordings/` at the repo root, write it with `python -m tools.evaluate --save-split-table split-table.json`. Reuse it with `python -m tools.evaluate --split-table split-table.json`. See the [evaluation options](../../edr/tools/evaluate.py).
Never edit it by hand.
