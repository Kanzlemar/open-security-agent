# Publishing Open Security Agent to PyPI

The package is published at [pypi.org/project/open-security-agent](https://pypi.org/project/open-security-agent/) through PyPI Trusted Publishing. No API token or password is stored anywhere: the `Publish to PyPI` workflow receives a short-lived OIDC credential that PyPI accepts only from this repository, the workflow file `publish-pypi.yml` and the `pypi` environment.

## Publishing a new version

PyPI never accepts the same version twice, so a fix always ships as a new version.

1. Set the new version in `pyproject.toml`, `open_security_agent/__init__.py` and the plugin manifests, and add a section to `CHANGELOG.md`. The tests fail if they disagree or if a documented install command names another version.
2. Merge to `main` and wait for the checks.
3. Push the tag `v<version>`. The `Release` workflow builds the wheel and source archive, attests their provenance and creates the GitHub release.
4. Run **Actions → Publish to PyPI → Run workflow** on `main` and enter the version. The build job checks both distributions and installs the wheel before the publish job uploads them.

## Verifying a release

```bash
pip install open-security-agent==0.19.0
open-security-agent search "SQL injection"
gh attestation verify open_security_agent-0.19.0-py3-none-any.whl --repo iannini25/open-security-agent
```

The last command checks a file downloaded from the GitHub release against its build provenance.
