# Contributing

Thank you for your interest. Issues and pull requests are welcome.

* **No real personal data.** Never put real names, e-mail addresses, phone
  numbers, account numbers or other personal data in issues, tests or examples.
  Use invented values (for example `jan.jansen@example.nl`, the test IBAN
  `NL91ABNA0417164300`).
* **Tests.** Run `python3 -m pytest` before opening a pull request, and add tests
  for new behaviour. The tests must pass on Python 3.10 to 3.13.
* **Standard library only** in the core code paths. Optional dependencies
  (PyYAML, Presidio) must stay optional.
* **Licence.** By contributing you agree that your contribution is licensed
  under the Apache License 2.0 (code) or CC BY 4.0 (papers and documentation),
  as for the rest of the repository.
* **Security issues:** see SECURITY.md; do not report them in public issues.
