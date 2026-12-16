# How to Contribute

Contributions are welcome: bug reports, documentation fixes and pull requests.

## License of Contributions

This project is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).
Unless you state otherwise, any contribution you submit is licensed under the
same terms, as described in section 5 of the license. You keep the copyright
to your contribution. Only submit work that you have the right to license this
way.

## Bug Reports

Include the version (`sasl-xoauth2-tool --version`), the distribution, and the
relevant log lines. Never include tokens, client secrets, private keys or
other credentials, and replace real mail addresses, host names and tenant IDs
with placeholders.

## Pull Requests

All changes, including those by maintainers, go through pull requests and
need a passing CI run (build, tests, sanitizers, and checks of the scripts).
Please:

- keep a pull request to one topic;
- add or update tests where it makes sense;
- update the README and, for user-visible changes, the ChangeLog;
- keep the existing copyright notices; new files carry the Apache 2.0
  header with "Copyright <year> The sasl-xoauth2 Authors".

## Security Issues

Do not report security vulnerabilities in public issues. Use GitHub's private
vulnerability reporting for this repository ("Security" tab, "Report a
vulnerability") instead.
