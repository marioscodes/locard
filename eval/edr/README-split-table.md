`split-table.json` freezes which benign / ai-no-agent family is in fit, tune or report, so a new family cannot shift the others (E144).
Write it with `python -m tools.evaluate --save-split-table`, use it with `--split-table`; the evaluation of record uses the saved one.
Never edit it by hand.
