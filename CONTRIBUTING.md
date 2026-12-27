# Contributing

1. Fork the repository and create a feature branch.
2. Run the test suite before and after your change: `python -m unittest discover -v`.
3. Add tests for every behaviour change (security-related changes need a regression test).
4. Keep the dependency list minimal — standard library preferred.
5. Never commit real scan results, credentials or target data.
6. Follow the existing code style (PEP 8, type hints, small modules).
