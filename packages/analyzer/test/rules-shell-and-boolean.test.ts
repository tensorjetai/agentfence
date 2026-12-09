import { describe, expect, it } from "vitest";
import { scanWorkflow } from "../src/index.js";

const scan = (source: string) => scanWorkflow({ path: ".github/workflows/test.yml", source });

const rulesFor = (source: string): string[] =>
  scan(source).findings.map((finding) => finding.ruleId);

// A privileged, write-scoped `pull_request_target` job: the only context where the AF003
// shell surface (a `run:` step that fetches a pull ref and checks it out) is reachable.
const shellSurface = (run: string): string =>
  `on: pull_request_target
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: materialize
        run: |
${run}
`;

// The same job with an agent step, so AF008's "credential persisted beside an agent"
// conjunct holds and the persist-credentials value is the only thing under test.
const credentialSurface = (persist: string): string =>
  `on: push
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: ${persist}
      - uses: anthropics/claude-code-action@v1
        with:
          prompt: Summarize the repository
          anthropic_api_key: \${{ secrets.ANTHROPIC_API_KEY }}
`;

describe("AF003 shell-materialised pull ref: comment precision", () => {
  it("does not treat a pull ref inside a shell comment as a fetch", () => {
    // Review 2 M1: a regression-guard comment that happens to spell out the ref used to
    // fire a CRITICAL AF003 (a blocking rule) on a job that fetches nothing from the PR.
    expect(
      rulesFor(
        shellSurface(
          `          git fetch origin main
          # we deliberately do NOT fetch refs/pull/42/head in this job
          git checkout FETCH_HEAD`,
        ),
      ),
    ).not.toContain("AF003");
  });

  it("does not treat a commented-out checkout of FETCH_HEAD as a materialisation", () => {
    // The mirror image: the ref is fetched for real, but the checkout that would put it in
    // the working tree is commented out, so nothing is materialised.
    expect(
      rulesFor(
        shellSurface(
          `          git fetch origin refs/pull/42/head
          # git checkout FETCH_HEAD`,
        ),
      ),
    ).not.toContain("AF003");
  });

  it("still detects the pair when the comment sits on an unrelated line", () => {
    // Precision must not cost recall: a real fetch plus a real checkout still fires even
    // with a `#` line and an inline comment in the same step.
    expect(
      rulesFor(
        shellSurface(
          `          # pinned by the release process
          git fetch origin refs/pull/42/head
          git checkout FETCH_HEAD  # adopt contributor tip`,
        ),
      ),
    ).toContain("AF003");
  });

  it("does not treat a hash inside a quoted string as a comment", () => {
    // The comment stripper has to respect quotes, or a legitimate quoted argument would be
    // truncated and a real materialisation would go missed.
    expect(
      rulesFor(
        shellSurface(
          `          git fetch origin "refs/pull/42/head" --message='#refs/pull/42/head'
          git checkout FETCH_HEAD`,
        ),
      ),
    ).toContain("AF003");
  });
});

describe("AF003 shell-materialised pull ref: backslash continuation", () => {
  it("detects a pull ref split across a backslash line continuation", () => {
    // Review 2 M2: `git fetch origin \` + newline + `  refs/pull/42/head` is the same fetch
    // command as its one-line form, so a single inserted newline must not bypass the rule.
    expect(
      rulesFor(
        shellSurface(
          `          git fetch origin \\
            refs/pull/42/head
          git checkout FETCH_HEAD`,
        ),
      ),
    ).toContain("AF003");
  });

  it("reports the fetched ref text as the finding source", () => {
    const finding = scan(
      shellSurface(
        `          git fetch origin \\
            refs/pull/42/head
          git checkout FETCH_HEAD`,
      ),
    ).findings.find((item) => item.ruleId === "AF003");
    expect(finding?.source).toContain("refs/pull/42/head");
  });

  it("still detects the one-line form", () => {
    expect(
      rulesFor(
        shellSurface(
          `          git fetch --depth=1 origin refs/pull/42/head
          git checkout -q FETCH_HEAD`,
        ),
      ),
    ).toContain("AF003");
  });

  it("does not join lines when the backslash is not a continuation", () => {
    // A trailing backslash inside a quoted string is not a line continuation, so the ref on
    // the next line belongs to a different command and must not be credited to `fetch`.
    expect(
      rulesFor(
        shellSurface(
          `          echo "path\\\\"
          refs/pull/42/head
          git checkout FETCH_HEAD`,
        ),
      ),
    ).not.toContain("AF003");
  });
});

describe("AF008 persist-credentials: static expression evaluation", () => {
  it("treats a statically false boolean expression as not persisting", () => {
    // Review 2 m1: GitHub expressions have real boolean operators, so `${{ false && true }}`
    // and `${{ !true }}` are statically FALSE. Firing AF008 on them was a false positive on
    // a job that never wrote the credential to disk.
    for (const persist of [
      "${{ false && true }}",
      "${{ !true }}",
      "${{ false || false }}",
      "${{ (false) }}",
      "${{ ! ( true && true ) }}",
    ]) {
      expect(rulesFor(credentialSurface(persist)), persist).not.toContain("AF008");
    }
  });

  it("still fires for a statically true expression and for anything not statically false", () => {
    for (const persist of [
      "${{ true }}",
      "${{ true && true }}",
      "${{ !false }}",
      "${{ github.event.inputs.persist }}",
      "${{ inputs.persist }}",
      "${{ !github.event.inputs.persist }}",
      "${{ false && github.event.inputs.persist }}",
    ]) {
      expect(rulesFor(credentialSurface(persist)), persist).toContain("AF008");
    }
  });

  it("keeps the bare and quoted literal cases working", () => {
    expect(rulesFor(credentialSurface("false"))).not.toContain("AF008");
    expect(rulesFor(credentialSurface("'False'"))).not.toContain("AF008");
    expect(rulesFor(credentialSurface('"FALSE"'))).not.toContain("AF008");
    expect(rulesFor(credentialSurface("${{ false }}"))).not.toContain("AF008");
    expect(rulesFor(credentialSurface("${{false}}"))).not.toContain("AF008");
    expect(rulesFor(credentialSurface("true"))).toContain("AF008");
  });
});
