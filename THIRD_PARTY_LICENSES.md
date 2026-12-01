# Third-party licenses

This project is released under the MIT License (see `LICENSE`). It includes the following third-party
material, which keeps its own license.

| Component | Location | License |
| --- | --- | --- |
| gVisor trace protocol definitions (`.proto`) and generated Go code (`.pb.go`) | `modules/dast/runtime/npm/sandbox/trace-collector/` | Apache License 2.0. The copyright headers in each file are kept, and the license text is in `LICENSE-APACHE-2.0.txt` in the same directory. |
| PrismJS | `apps/dashboard/assets/vendor/` | MIT. See `PRISM-LICENSE.txt` in the same directory. |
| Pretendard (variable font and subsets) | `apps/dashboard/assets/fonts/` | SIL Open Font License 1.1. See `OFL.txt` in the same directory. |
| Code highlighting colours adapted from the highlight.js GitHub light and dark themes | `apps/dashboard/assets/code-highlight.css` | BSD 3-Clause. See `HIGHLIGHTJS-LICENSE.txt` in `apps/dashboard/assets/`. |
| npm and PyPI logos | `apps/dashboard/assets/brands/` | Trademarks of their owners (npm, Inc. and the Python Software Foundation), used only to label the ecosystem. They do not imply affiliation or endorsement. Sources are listed in `README.md` in the same directory. |

The evaluation methodology refers to the DataDog malicious-software-packages dataset and to GuardDog.
Neither is included in this repository, and no samples from them are redistributed.

Python, Go and JavaScript dependencies are installed from their registries and are covered by their own
licenses. Run `uv pip list` or `go list -m all` for the versions in use.
