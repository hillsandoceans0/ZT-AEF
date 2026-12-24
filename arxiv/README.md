# arXiv source package

This directory contains the editable source materials for preparing an arXiv submission.

- `ZT-AEF_v1.0.tex` — LaTeX manuscript source.
- `references.bib` — BibTeX records for the cited standards and foundational text.
- `SUBMISSION_METADATA.md` — draft title, abstract, categories, and keywords.

## Before submission

1. Compare the LaTeX source line-by-line with `../docs/ZT-AEF_Research_Paper_v1.0.md`.
2. Compile the TeX source in a clean TeX Live environment and resolve all warnings and errors.
3. Confirm the bibliography records and every citation against the publisher / standards body.
4. Ensure the PDF, source, abstract, author metadata, and GitHub release all describe the same manuscript version.
5. Obtain independent technical and editorial review.
6. The author must review and approve the final arXiv upload and select the applicable license.

The current manuscript reports finite abstract-model TLC results only. It does not claim production security, certification, or peer review. The original three-valued two-nonce/two-flow session model did not complete and must not be represented as a passing run.

The `.bib` file is a reusable bibliography source. The manuscript currently prints its references as a numbered section; it does not yet invoke BibTeX. If switching to BibTeX, update citations and compile the complete bibliography before submission.
