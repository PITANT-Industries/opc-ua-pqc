# Experimental source release

The first release targets native OPC UA Client/Server over `opc.tcp` on the pinned draft-02 profile. Its demonstration connects two explicitly provisioned applications, reads a typed value over the authenticated channel, renews the channel token, and reads again in the same Session. The policy identifier is provisional. [Project milestones](pqc-project.md) · [Draft status](https://datatracker.ietf.org/doc/draft-liu-iotops-pqc-uasc/)

## Validate the release commit

1. Identify the exact commit and upstream source revision. Run the native SecureChannel and Session tests, both frozen wire checks, and the unmodified client's classical compatibility test. Record the CI run and the commands for the separate-process demo. Include the OpenSSL, compiler, OS and architecture versions actually exercised.
2. Record independent protocol and implementation review against that commit. Cover the signed transcript, the application credential proofs, per-token usage limits, nonce uniqueness and rollover, previous-token expiry, and fail-closed behavior. Record findings, fixes and the commits retested after remediation.
3. Record the interoperability and device results with enough detail to repeat them. Include the exact peer implementation and revision, or the limits of the search for one. Separate desktop and named industrial gateway measurements and keep the classical policy and workload with each comparison. [Interop and device acceptance](https://github.com/PITANT-Industries/opc-ua-pqc/issues/5)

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

Enable GitHub private vulnerability reporting when the repository becomes public and confirm the form from the published security policy. Include the operator instructions for trust provisioning, renewal and credential replacement, and record PITANT's publication decision and the approved commit. The published notes should identify the tested draft, documented implementation conventions, supported platforms, interoperability scope and review evidence. [Security policy](../SECURITY.md) · [GitHub configuration](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository) · [Release acceptance](https://github.com/PITANT-Industries/opc-ua-pqc/issues/6)
