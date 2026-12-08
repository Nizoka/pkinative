# Support

Thanks for using **pkinative**! Here is where to get help depending on what you need.

## :books: Documentation

- **Quick start & API overview:** [README.md](./README.md)
- **In-depth guides:** [`docs/guides/`](./docs/guides/) (quick start, use cases, the CLI and MCP references and their use cases, security model, conformance, standards, error codes, choosing a library and a surface, migrating from node-forge or pkijs), also at [pkinative.dev](https://pkinative.dev/guides/)
- **The command line and the MCP server:** [pkinative-cli](https://github.com/Nizoka/pkinative-cli) and [pkinative-mcp](https://github.com/Nizoka/pkinative-mcp) are separate repositories with their own issue trackers and agent contracts ([CLI](https://github.com/Nizoka/pkinative-cli/blob/main/docs/AGENT_CONTRACT.md), [MCP](https://github.com/Nizoka/pkinative-mcp/blob/main/docs/AGENT_CONTRACT.md)); report a problem of the command or the server there, and one of the engine here
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)
- **Roadmap:** [ROADMAP.md](./ROADMAP.md)

## :question: Questions, bugs & feature requests

- **GitHub Issues** — [github.com/Nizoka/pkinative/issues](https://github.com/Nizoka/pkinative/issues) — the one public channel.
  Use it for how-to questions too: most of them are a documentation gap, and an issue is where that gets fixed.
  Before opening an issue, please:
  1. Search existing issues — it may already be reported or resolved.
  2. Reproduce on the latest release on npm.
  3. Include a **minimal reproduction** (code + inputs) and the **exact error code** (`err.code`) or the expected vs actual output.
  4. Attach the certificate or DER blob when relevant — **never a private key**. Public certificates only; redact anything confidential.

Templates are provided for bug reports, feature requests, conformance reports, interoperability reports and maintenance.

## :lock: Security vulnerabilities

**Do not open public issues for security problems.**

See [SECURITY.md](./SECURITY.md) for the private disclosure procedure (GitHub Security Advisories).
We acknowledge reports within 48 hours and target a fix within 7 days for Critical severity and within 14 days for High severity.

## :handshake: Contributing

Interested in contributing? Start with [CONTRIBUTING.md](./CONTRIBUTING.md) and our
[Code of Conduct](./CODE_OF_CONDUCT.md).

## :warning: What is *not* supported

- **Private email support** — we do not offer one-on-one support; please use the public issue tracker above so the whole community benefits.
- **Commercial SLAs** — pkinative is MIT-licensed open source with no warranty, and no service-level agreement is offered. Consider sponsoring or contributing patches if you rely on it heavily. Integrating pkinative into your product is a separate matter, framed by a written quote: [2x2 services](https://2x2.fr/en/services/).
- **Legacy Node versions** — only Node.js **22**, **24** and **26** are tested in CI (with Deno, Bun and headless Chromium smoke tests). Node.js below 22 is outside `engines` and is not supported.

## :sparkles: Sponsor

If pkinative saves you time or money, three things keep its development sustainable:

- **GitHub Sponsors** — [github.com/sponsors/Nizoka](https://github.com/sponsors/Nizoka), once or monthly.
- **A Plika licence** — [plika.app](https://plika.app) is the personal-finance application of pkinative's author; buying a licence is another way to
  fund the time spent on the *native* libraries. It is the purchase of that product, not a donation: it buys nothing in pkinative, neither support nor priority.
- **Bitcoin** — the address [below](#bitcoin).

pkinative is published by [2x2](https://2x2.fr/en/). What GitHub Sponsors or Bitcoin brings is business income of 2x2, not a donation: it comes with no tax receipt,
and it buys no support, priority or response time. The only counterparts are those the GitHub Sponsors page describes; a payment in Bitcoin has none.

Starring the repository helps too.

### Bitcoin

Native SegWit (bech32, P2WPKH) on the Bitcoin mainnet:

```text
bc1q2yja00rn7rc2t4un667qsn0hld32dsapfh87rk
```

BIP-21 URI, to paste into a wallet: `bitcoin:bc1q2yja00rn7rc2t4un667qsn0hld32dsapfh87rk`.

Copy the address from this file in the repository, and check its first and last characters in your wallet before you send: a payment in Bitcoin is not refundable.
The same address is in [`funding.json`](funding.json) and [README.md](README.md), and `package.json` (`npm fund`) and `.github/FUNDING.yml` link to this section;
`npm run verify:docs` holds the three copies equal and checks the bech32 checksum (rule `funding`).

## :email: Contact

- **Security** — [security@pkinative.dev](mailto:security@pkinative.dev), or GitHub private vulnerability reporting; the procedure is in [SECURITY.md](./SECURITY.md).
- **Anything that cannot be a public issue** — [hello@pkinative.dev](mailto:hello@pkinative.dev). It is not a support channel: questions and bugs go to the issue tracker above.
