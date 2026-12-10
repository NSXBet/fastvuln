// Commit messages follow Conventional Commits
// (https://www.conventionalcommits.org). CI checks every new commit with
// `mise run commitlint`; merge commits are skipped by commitlint itself.
export default {
  extends: ["@commitlint/config-conventional"],
  rules: {
    // Subjects may start with a name or identifier: SyncFromOSV, ADR-0010, Go.
    "subject-case": [0],
    // Long URLs and command lines in bodies are fine.
    "body-max-line-length": [0],
    "footer-max-line-length": [0],
  },
};
