# Experimental source release

The first release targets native OPC UA Client/Server over `opc.tcp` on the pinned draft-02 profile. Its demonstration connects two explicitly provisioned applications, reads a typed value over the authenticated channel, renews the channel token, and reads again in the same Session. The policy identifier is provisional. [Project milestones](pqc-project.md) · [Draft status](https://datatracker.ietf.org/doc/draft-liu-iotops-pqc-uasc/)

## Validate the release commit

1. Identify the exact commit and upstream source revision. Run the native SecureChannel and Session tests, the frozen wire checks, and the unmodified client's classical compatibility test. Record the CI run and the commands for the separate-process demo. Include the OpenSSL, compiler, OS and architecture versions actually exercised.
2. Record the status of independent protocol and implementation review against that commit. If review is pending when publishing an evaluation prerelease, say so in the release notes and invite independent review in a public issue. Before declaring production readiness, complete formal independent review of the signed transcript, the application credential proofs, per-token usage limits, nonce uniqueness and rollover, previous-token expiry, and fail-closed behavior. Record findings, fixes and the commits retested after remediation. [Public review invitation](https://github.com/PITANT-Industries/opc-ua-pqc/issues/7)
3. Record the interoperability and device results with enough detail to repeat them. Include the exact peer implementation and revision, or the limits of the search for one. Separate desktop and named industrial gateway measurements and keep the classical policy and workload with each comparison. Identify which open measurements or interoperability gaps PITANT has accepted for this experimental release. [Interop and device acceptance](https://github.com/PITANT-Industries/opc-ua-pqc/issues/5)

## Check the source distribution

Preserve upstream history, `LICENSE`, `LICENSE-CC0`, file-level notices, and notices for vendored dependencies and schemas. List the files and submodule pointers for the exact candidate and check the delta from open62541. The default reduced-namespace source archive uses the files in the root repository. Optional builds using external modules or the full NodeSet require a Git checkout with the corresponding submodules initialized at their recorded commits. Review the repository history, fixtures, issue discussions, Actions logs and assets under the intended public visibility. Identify disposable test credentials and synthetic fixture values in their documentation. [Dependency notices](../deps/README.md) · [GitHub visibility rules](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility)

Build and hash an archive from the selected tag. Use a fresh extraction for the build and a separate tagged clone for the stock-client compatibility script, which needs Git history.

```sh
release_tag=v0.1.0-experimental
release_dir="opc-ua-pqc-${release_tag}"
git ls-tree -r --full-tree "$release_tag"
git -c tar.gz.command='gzip -cn' archive --format=tar.gz \
  --prefix="${release_dir}/" --output="${release_dir}.tar.gz" "$release_tag"
shasum -a 256 "${release_dir}.tar.gz"
tar -xf "${release_dir}.tar.gz"
cmake -S "$release_dir" -B "${release_dir}-build" -DCMAKE_BUILD_TYPE=Release \
  -DUA_ENABLE_ENCRYPTION=OPENSSL -DUA_ENABLE_EXPERIMENTAL_PQC_KEM=ON \
  -DUA_NAMESPACE_ZERO=REDUCED
cmake --build "${release_dir}-build" --target open62541 --parallel 4
```

The release notes identify the tested draft, documented implementation conventions, supported platforms, interoperability scope and review evidence. Include the operator instructions for trust provisioning, renewal and credential replacement. [Session configuration](pqc-session.md) · [Release acceptance](https://github.com/PITANT-Industries/opc-ua-pqc/issues/6)

## Publish and open contributions

1. Record PITANT's approval of the release commit and publication scope. For a visibility change on the existing repository, the scope includes its Git history, issues and Actions logs. Recheck the approved commit, draft assets and checksums immediately before publication. [GitHub visibility rules](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility)
2. Make the repository public. Protect `main` from force pushes and deletion. Require a pull request, an approving maintainer review and the GitHub Actions `baseline` check before merging. Require maintainer approval for workflows from outside contributors and keep the workflow token read-only. [Protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches) · [Outside contributor workflows](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/approve-runs-from-forks)
3. Enable private vulnerability reporting and confirm the form linked from the security policy. Enable repository conduct reporting for eligible contributors and check the maintainer's report queue. Confirm that GitHub Issues, forks and pull requests are available. [Security policy](../SECURITY.md) · [Vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) · [Conduct reporting](https://docs.github.com/en/communities/moderating-comments-and-conversations/managing-how-contributors-report-abuse-in-your-organizations-repository)
4. Publish the experimental prerelease. Verify from a signed-out client that the tag resolves to the approved commit, the source and release assets are readable, downloaded bytes match the checksums, and the issue forms and contribution guide are reachable. Submitting an issue or pull request requires a GitHub account. [Contribution guide](../CONTRIBUTING.md)
