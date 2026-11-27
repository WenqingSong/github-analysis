# tests/fixtures

Shared, offline test data. No real secrets may be committed here.

Planned layout (owned by BE-01; business agents only add subdirectories):

```text
fixtures/
  github/      # recorded GitHub REST responses consumed through respx
  repos/       # small source trees converted to FileInventory by tests
  llm/         # canned model responses for the mock provider
```

Until BE-02 lands, scanners must be exercised with `tests.factories`
(`make_inventory`, `make_file_entry`) and `tests.fakes.InMemoryFileReader`.
