# Contributing

Thank you for wanting to improve keen-pbr. This project runs on real routers, so contributions need to be specific, tested, and easy to review.

## Before Opening a Pull Request

Use the bug or installation template if Issues are available. Otherwise include the same reproduction details in the pull request. Never publish vulnerabilities here; follow [SECURITY.md](SECURITY.md).

Maintainers: [offline demo and Issues launch checklist](docs/demo-and-issues.ru.md).

Use synthetic examples. Review the local JSON from `keen-pbr doctor` before sharing. Do not post `status`, raw logs, client addresses, configuration files, subscription links, keys, cookies or backups.

## Testing Requirements

Run focused checks. For router-dependent behavior, document the model, Entware target, firmware, expected result and rollback procedure. Test only on an authorized device; if unavailable, mark hardware acceptance as pending. Do not present fixtures as a router test.

Code that was not tested by the pull request author will not be merged.

## AI-Generated Code

AI tools are welcome as assistants, but the pull request author is responsible for the result.

If you use AI-generated code, you must read it, understand it, and test it yourself in a real environment before submitting it.

Untested AI-generated code will be rejected. Maintainers do not have enough time to debug changes that the author has not personally verified.

## Build

Always build from the repository root with:

```sh
make
```

This runs the project CMake configuration and build through the root `Makefile`.

## Generated Files

Do not edit generated files by hand. Update the source schema or configuration and run the appropriate generation command instead.

For backend API types:

```sh
make generate
```

For the frontend API client and models:

```sh
make frontend-api-generate
```

## Frontend

The frontend lives in the `frontend/` directory.

Use `bun` and `bunx` for frontend package management and tooling. Do not use `npm`, `pnpm`, or `yarn` unless maintainers explicitly ask for it.

The frontend uses `base-ui` instead of `radix-ui`.

## Pull Request Checklist

Before submitting a pull request, make sure that:

- [ ] there is a linked issue or a self-contained description
- [ ] the project builds successfully
- [ ] hardware-dependent behavior and outstanding acceptance checks are identified
- [ ] test results are included and checked for sensitive data
- [ ] all submitted code was read, understood, and verified by the author
- [ ] any AI-generated code was personally reviewed and tested by the author

## Review Expectations

Keep pull requests focused. Small, well-scoped changes are easier to review and safer to merge.

Avoid unrelated refactoring in feature or bugfix pull requests. If a cleanup is needed, open a separate issue or pull request for it.

Maintainers may ask for additional logs, reproduction steps, or router-specific testing before merging.
