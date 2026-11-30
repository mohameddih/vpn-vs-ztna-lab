package ztna.authz

# Zero Trust authorization policy (policy-as-code).
#
# The Policy Decision Point (PDP) sends one JSON document describing the
# request. This policy returns a single `decision` object. Default is deny:
# nothing is allowed unless a rule explicitly allows it ("never trust").
#
# Input shape (see services/pdp/app.py for how it is assembled):
# {
#   "subject": {"user": "alice", "role": "engineer", "mfa": true},
#   "device":  {"id": "...", "managed": true, "disk_encrypted": true,
#               "patched": true, "posture_score": 90},
#   "resource":{"app": "crown-jewels-api", "path": "/api/records",
#               "method": "GET", "sensitivity": "high"},
#   "context": {"token_valid": true, "token_bound_to_device": true,
#               "hour_utc": 14}
# }

import rego.v1

default decision := {"allow": false, "reason": "default deny", "obligations": []}

# A request is allowed only when every guard passes. Each guard is a set of
# strings; a request is allowed iff no guard produced a violation.
decision := {"allow": true, "reason": "all checks passed", "obligations": obligations} if {
	count(violations) == 0
}

decision := {"allow": false, "reason": concat("; ", violations), "obligations": []} if {
	count(violations) > 0
}

# ---- Guards (each adds a human-readable string when it fails) ----

violations contains "token invalid or expired" if {
	not input.context.token_valid
}

violations contains "token not bound to the presenting device" if {
	not input.context.token_bound_to_device
}

violations contains "MFA not satisfied" if {
	not input.subject.mfa
}

violations contains "device is not managed/enrolled" if {
	not input.device.managed
}

violations contains sprintf("device posture below threshold (%d < %d)", [input.device.posture_score, min_posture]) if {
	input.device.posture_score < min_posture
}

# Role must be permitted for the resource (least privilege).
violations contains sprintf("role %q not permitted on %q", [input.subject.role, input.resource.app]) if {
	not role_allowed
}

# High-sensitivity resources require a fully healthy device, not just enrolled.
violations contains "high-sensitivity resource requires disk encryption and current patches" if {
	input.resource.sensitivity == "high"
	not fully_healthy
}

# ---- Helpers ----

min_posture := 70

fully_healthy if {
	input.device.disk_encrypted
	input.device.patched
}

# Access matrix: which roles may reach which apps.
app_roles := {
	"crown-jewels-api": {"engineer", "admin"},
	"internal-web": {"engineer", "admin", "contractor"},
}

role_allowed if {
	allowed := app_roles[input.resource.app]
	allowed[input.subject.role]
}

# Obligations are returned to the PEP/app as hints (defense in depth).
obligations contains "audit" # every allowed request is audited

obligations contains "read-only" if {
	input.subject.role == "contractor"
}
