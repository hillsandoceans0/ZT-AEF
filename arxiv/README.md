# arXiv source package

This folder contains the editable files for preparing a submission of the ZT-AEF paper.

- `ZT-AEF_v1.1.tex` is the LaTeX manuscript.
- `references.bib` contains BibTeX entries for the cited standards and background material.
- `SUBMISSION_METADATA.md` contains the current title, abstract, suggested categories, and keywords.

## Before submitting

The source package is a preparation package, not a submission-ready guarantee. Before uploading it to arXiv:

1. Compare the LaTeX manuscript with the research paper in `../docs/` and resolve any differences.
2. Compile it in a clean TeX Live environment. Check the PDF visually, not just for successful compilation.
3. Verify every reference against the original standards body, publisher, or author source.
4. Make sure the title, abstract, author details, version number, and claims match across the PDF, source, repository, and release.
5. Ask someone with relevant security and formal-methods experience to review the technical content.
6. Review the final PDF and source yourself, then choose the arXiv license and submit under your own account.

The verification results in this paper concern the finite abstract models and configurations listed in the manuscript. In particular, the original three-valued session model with two nonces and two flows did not complete. It must not be described as a passing verification run.

The manuscript currently prints its references directly as a numbered list. The `.bib` file is included as a reusable bibliography source, but is not yet called by BibTeX in the current TeX file. If you decide to switch to BibTeX, update the citation commands and compile the bibliography as part of that change.
