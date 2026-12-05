#!/bin/sh
# Regenerates gradle/verification-metadata.xml after a dependency change. `clean` forces the
# lazily resolved configurations; review the diff before committing it.
set -eu
cd "$(dirname "$0")/.."
exec ./gradlew clean --write-verification-metadata sha256 build :tests:pitest spotlessCheck \
  cyclonedxBom dist :sim:shadowJar :tools:installDist :tests:realCardClasses \
  :tests:admissionProbeCap :tests:memProbeCap :tests:realCard :tests:generateVectors
