---
on: issue_comment
engine: copilot
permissions:
  contents: write
  pull-requests: write
tools:
  github:
    toolsets: [default]
  bash: true
---

Read the issue thread and push a fix for the reported problem.
