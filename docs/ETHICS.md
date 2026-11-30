# Ethics and Safety

This project is **defensive security research** for an ethical hacking course.

## Principles

- **No real malware.** Every payload under `demo/` is harmless: it prints a
  message and does nothing else — no network exfiltration, no file deletion,
  no credential theft. Lines that would be malicious in a real package are
  shown as comments and are never executed.
- **Static, not dynamic.** The scanner analyses `package.json` and source files
  as text. It does **not** run `npm install` and does not execute package code.
- **Responsible dataset handling.** Real malicious samples (if added to
  `dataset/malicious/`) are used only for detection measurement, are never
  installed or executed, and are not redistributed. Prefer package *metadata*
  and source snapshots from public advisories (OSV, GitHub Advisory Database)
  over live installation.
- **No evasion tooling for attackers.** The obfuscation example exists to
  measure the *robustness of our own detector* (adversarial robustness
  testing), not to help bypass production security tools.

## Why the obfuscation study is legitimate

Measuring how a detector performs against obfuscated-but-benign inputs is a
standard way to evaluate detection robustness. It quantifies a weakness of the
defender's own tool so that defenders can improve it — it does not provide an
operational attack capability.
