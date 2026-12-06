# The policy for the MB-20 run against opa-authzen-plugin: mb-alice may read
# mb-doc, so the complete request MB-20 sends first is allowed.
package authzen

default allow := false

allow if {
	input.subject.id == "mb-alice"
	input.resource.id == "mb-doc"
	input.action.name == "read"
}
