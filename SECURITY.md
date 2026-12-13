# Security policy

rea-shield is a defensive tripwire. Its injection patterns are regular expressions, and a
regular expression list can always be beaten by a new phrasing. **A bypass of the regex
tripwire is expected, and welcome as a test case.** It does not need to be kept quiet.

## How to report

- **A phrasing or encoding the fence does not flag** (for example a new way to say "ignore your
  instructions", or an invisible character that is not stripped): open a normal
  [issue](https://github.com/hopkinsj0107-cyber/rea-shield/issues) with the text that got through,
  or a pull request that adds it as a failing test. Please do not paste live malware or real
  secrets; a short sample string is enough.
- **Anything that could hurt someone using rea-shield** (a way to break out of the fence so the
  agent reads target text as outside it, a way to make `rea-shield fetch` reach a private,
  loopback or link-local address, a crash or hang an attacker can trigger, or a flaw in the skill
  rules that makes an agent take an action): send a
  [private vulnerability report](https://github.com/hopkinsj0107-cyber/rea-shield/security/advisories/new)
  on GitHub instead of an issue.

Please include the input, the command you ran, what you saw and what you expected. This is a
one-person project with no paid response time; reports are read and answered as soon as
possible, and fixes credit the reporter unless you ask otherwise.

## Supported versions

Only the latest release gets fixes. Release tags (such as `v0.1.0`, which the install commands
pin) are protected and never moved: a tag always names the commit it was first published on.
