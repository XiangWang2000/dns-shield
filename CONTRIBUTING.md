# Contributing to DNS Shield

For a bug report, include the Android and DNS Shield versions, steps to reproduce, and what you expected to happen. Remove private domains, IP addresses, and app names from logs and screenshots.

## Before changing code

- Read the [development guide](docs/development.md) for the module layout, Android toolchain, asset workflow, and verification commands.
- Keep each pull request focused on one change. Do not commit local SDK paths, keystores, build outputs, captures, or user data.
- For changes to rules, resolvers, backups, or networking, test both valid and rejected inputs. Check that a failed operation leaves the previous settings intact.

## Build and verify

Install Git, JDK 21, Android SDK Platform 37.1, NDK 27.2.12479018, PowerShell and Python 3. The verification script calls `python` from your PATH. Initialize the native TCP submodules from the repository root.

~~~powershell
git submodule update --init --recursive
~~~

On Windows, run the full check from the repository root. On macOS and Linux, use `pwsh -NoProfile -File ./verify.ps1`.

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\verify.ps1
~~~

This checks Python tooling, Android lint and JVM tests, and builds Debug and isolated instrumentation APKs. Building a test APK does not run it on a device. Describe any device or network testing you actually performed and identify untested conditions.

For a narrow local check, use the scoped commands documented in [docs/development.md](docs/development.md). CI still chooses its required scope from changed files.

## Blocklist and suffix data

Do not edit generated production assets by hand. Follow the pinned-source download, build, and verification procedure in [docs/development.md](docs/development.md). Include source and manifest changes together when updating packaged data.

## Pull requests

Explain the user-visible effect, the reason for the change, and any compatibility or privacy impact. Include regression coverage and the exact checks you ran. For UI changes, include a screenshot when useful. Never include credentials or private resolver details.
