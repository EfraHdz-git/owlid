# Security policy

Owlid is a security tool, so we take reports seriously and answer quickly.

## Reporting a vulnerability

Please report privately through GitHub's **Report a vulnerability** button on this repository (Security tab, private vulnerability reporting). Do not open a public issue for a vulnerability.

Include what you found, how to reproduce it, and the impact you expect. We aim to acknowledge within 3 business days and to agree on a disclosure date with you; fixes for critical issues ship as soon as they are ready.

## Scope

In scope: the `owlid` binary (hook, daemon, gateway, tray, CLI), the hub server and its web pages, the release and install scripts. The design goals we defend are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), section 12; known residual risks are listed in section 12.4 and are not new findings unless you show a way past their mitigation.

## Supported versions

Security fixes go into the latest release.
