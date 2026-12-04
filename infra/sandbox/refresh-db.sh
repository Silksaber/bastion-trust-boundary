#!/bin/sh
# Fetch the offline vulnerability databases: Trivy's and OSV-Scanner's.
#
# This used to be two `RUN` blocks in the Dockerfile. It is a script now because a
# refresh does not need a fifteen-minute rebuild: the worker runs a throwaway container
# from the `bastion-sandbox:base` tag with `/bin/sh` as the entrypoint and this file as
# its single argument, commits the result, and the next scan picks it up. The build runs
# the very same steps, so the two cannot drift.
#
# It still needs the network — this is the one place in the sandbox's life that does.
# The image it produces does not: at run time there is no network namespace at all
# (ADR-004), which is why the databases are baked in rather than fetched per scan.
#
# Safe to run twice: the old database directories are removed before the new ones are
# written, and every temp directory is deleted on the way out.
set -eux

# Trivy looks in $HOME when it is asked for a cache; the refresh container is started
# with no environment of its own, so nothing guarantees this is set to anything writable.
HOME=/tmp
export HOME

# --- Trivy ------------------------------------------------------------------
TRIVY_CACHE=/tmp/trivy-cache
rm -rf /opt/bastion/trivy-db "${TRIVY_CACHE}"
trivy --cache-dir "${TRIVY_CACHE}" image --download-db-only
mkdir -p /opt/bastion/trivy-db
cp "${TRIVY_CACHE}/db/trivy.db" "${TRIVY_CACHE}/db/metadata.json" /opt/bastion/trivy-db/
rm -rf "${TRIVY_CACHE}"

# --- OSV-Scanner ------------------------------------------------------------
# OSV-Scanner downloads a per-ecosystem database, and it only downloads the ecosystems
# it can see in front of it. The seed directory below exists purely to name them: one
# manifest per ecosystem we support, containing one package each. Without it the image
# would ship a database covering whatever happened to be in the last thing built.
rm -rf /opt/bastion/osv-db /tmp/osv-seed
mkdir -p /tmp/osv-seed
cd /tmp/osv-seed
printf 'flask==0.12.2\n' > requirements.txt
printf '{"name":"seed","lockfileVersion":2,"packages":{"node_modules/lodash":{"version":"4.17.15"}}}\n' > package-lock.json
printf 'module seed\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.6.0\n' > go.mod
printf 'GEM\n  specs:\n    rack (2.0.6)\n\nDEPENDENCIES\n  rack\n' > Gemfile.lock
printf '[[package]]\nname = "time"\nversion = "0.1.44"\n' > Cargo.lock
printf '{"packages":[{"name":"guzzlehttp/guzzle","version":"6.5.0"}]}\n' > composer.lock
printf '<project><modelVersion>4.0.0</modelVersion><groupId>seed</groupId><artifactId>seed</artifactId><version>1</version><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>\n' > pom.xml
# NuGet, Hex and Pub are in the OSV adapter's manifest list too. Unseeded, OSV-Scanner
# exits 127 ("no offline version of the OSV database") on any repository holding one of
# their lockfiles, and the run loses every OSV result, not just that ecosystem's. The
# recall corpus found this on a packages.lock.json.
printf '{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"}}}}\n' > packages.lock.json
printf '%%{\n  "plug": {:hex, :plug, "1.11.0", "0000000000000000000000000000000000000000000000000000000000000000", [:mix], [], "hexpm", "0000000000000000000000000000000000000000000000000000000000000000"},\n}\n' > mix.lock
printf 'packages:\n  http:\n    dependency: "direct main"\n    description:\n      name: http\n      url: "https://pub.dev"\n    source: hosted\n    version: "0.13.0"\nsdks:\n  dart: ">=2.12.0 <3.0.0"\n' > pubspec.lock
OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/opt/bastion/osv-db \
  osv-scanner scan source --offline-vulnerabilities --download-offline-databases \
  --format json -r /tmp/osv-seed > /dev/null 2>&1 || true
rm -rf /tmp/osv-seed
# Every ecosystem seeded above must have arrived. One missing is a database that fails
# every repository using it, so the build (or the refresh) stops here instead.
for ecosystem in PyPI npm Go RubyGems crates.io Packagist Maven NuGet Hex Pub; do
  test -s "/opt/bastion/osv-db/osv-scalibr/${ecosystem}/all.zip" \
    || { echo "OSV database for ${ecosystem} is missing" >&2; exit 1; }
done

# --- Permissions ------------------------------------------------------------
# The scanners run as the sandbox user, never root, and must be able to read both trees.
# OSV-Scanner creates its cache directory 0750 when it does not exist, which is the case
# on every refresh (the old tree is removed above): the database downloads fine and then
# reads as empty to everyone but root. Set the mode outright rather than relying on how
# either tool creates directories. The refresh's canary is what caught this.
chmod -R a+rX /opt/bastion/trivy-db /opt/bastion/osv-db
du -sh /opt/bastion/osv-db
