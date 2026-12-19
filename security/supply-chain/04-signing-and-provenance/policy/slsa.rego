# Admission policy for SLSA provenance, evaluated by `cosign verify-attestation --policy policy/slsa.rego`.
# Input is the in-toto statement; the image is admitted only if our CI built it from our repository.
# Author: Animesh Kumar Dubey
package signature

import rego.v1

default allow := false

trusted_builders := {"https://ci.example.test/orders/builder@v1"}

allow if {
	input.predicateType == "https://slsa.dev/provenance/v1"
	input.predicate.runDetails.builder.id in trusted_builders
	input.predicate.buildDefinition.externalParameters.repository == "https://git.example.test/orders"
	startswith(input.predicate.buildDefinition.externalParameters.ref, "refs/tags/v")
}
