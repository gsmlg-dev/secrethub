# Asset build inputs

The Core package builds frontend assets with `mix npm.ci` and
`mix duskmoon_bundler.build secrethub_web --tailwind`. Asset compilation does not
start SecretHub or load production runtime configuration.

The published Vize 10.1.16 GNU compiler requires glibc 2.43 or newer.
Linux development and release builds use Nixpkgs 26.11 with glibc 2.44.
The development shell provides Elixir 1.18, OTP 28 and PostgreSQL 16 from
that stable input. Run `devenv update` after changing the inputs, then
`devenv shell -- assets-build` to compile the frontend locally.

The release flake also uses 26.11 for Apple Silicon. Its Intel Mac packages
and shell use the 26.05 Darwin branch, the last Nixpkgs release supporting
`x86_64-darwin`.

Core GNU release builds on GitHub Actions use the hosted
[`ubuntu-26.04` and `ubuntu-26.04-arm` images](https://github.com/actions/runner-images#available-images).
The [upstream maintainer documents the GNU compiler baseline](https://github.com/duskmoon-dev/duskmoon-bundler/issues/9#issuecomment-6396025627).
The Alpine Docker builders use separate musl native artifacts.

`npm-cache.nix` fetches packages using the integrity values in the root
`package-lock.json`. `tailwind-runtime.json` pins the bundler's separate compiler
runtime to Tailwind 4.3.5 and the typography dependency graph.
`prepare-tailwind-runtime.exs` links that runtime from the cache without registry
resolution. Update the runtime graph when the bundler's Tailwind requirements
change.

`native-artifacts.json` records archive URLs and SHA-256 checksums from the
published native dependency checksum files for every supported flake system.
Update these records when DuskmoonBundler or MDEx native versions change. Both
RustlerPrecompiled, ZiglerPrecompiled and ElixirMake receive the resulting
offline cache, including LazyHTML's precompiled parser.

After changing Mix dependencies, regenerate the `fetchMixDeps` hash and build the
Core package to verify the asset cache and native artifacts together. A syntax
check or dependency hash alone does not qualify the complete Nix package.
