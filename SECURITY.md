# Security policy

## Report a vulnerability in deepwatch

Please do not open a public issue. Use
[Report a vulnerability](https://github.com/w4t33r/deepwatch-cli/security/advisories/new) in the
Security tab: only the maintainers see it. If the form is not available, open an issue that
asks for a private contact and says nothing else.

Say which version you used and how to reproduce the problem. Do not attach live malware: a
package name, a version and a description are enough.

Fixes go into the latest release only.

## What counts

deepwatch reads lockfiles, registry answers and tarballs that an attacker may have written.
These are vulnerabilities:

- something in them runs code, writes a file outside the cache, or makes deepwatch request a
  URL that it should not;
- a scan passes without a warning although a check did not run (a silent pass);
- a lockfile entry hides a package from the scan;
- text from outside reaches a terminal, a GitHub annotation, a CSV or a SARIF file as something
  other than text;
- one regular expression or file makes a scan hang or run out of memory.

These are ordinary issues, so please open one:

- a malicious release that no rule recognizes (template "Missed attack");
- an honest release that is flagged (template "False alarm").

A malicious npm package itself goes to npm ("Report malware" on its page) and to
[ossf/malicious-packages](https://github.com/ossf/malicious-packages), where OSV, and so
deepwatch, takes it from.
