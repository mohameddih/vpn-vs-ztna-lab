package ztna.authz_test

import data.ztna.authz
import rego.v1

# A fully compliant engineer reaching the high-sensitivity API.
base_input := {
	"subject": {"user": "alice", "role": "engineer", "mfa": true},
	"device": {
		"id": "dev-1", "managed": true, "disk_encrypted": true,
		"patched": true, "posture_score": 90,
	},
	"resource": {
		"app": "crown-jewels-api", "path": "/api/records",
		"method": "GET", "sensitivity": "high",
	},
	"context": {"token_valid": true, "token_bound_to_device": true, "hour_utc": 14},
}

test_compliant_engineer_allowed if {
	d := authz.decision with input as base_input
	d.allow
}

test_default_deny_on_empty_input if {
	d := authz.decision with input as {}
	not d.allow
}

test_invalid_token_denied if {
	i := json.patch(base_input, [{"op": "replace", "path": "/context/token_valid", "value": false}])
	d := authz.decision with input as i
	not d.allow
}

test_token_not_device_bound_denied if {
	i := json.patch(base_input, [{"op": "replace", "path": "/context/token_bound_to_device", "value": false}])
	d := authz.decision with input as i
	not d.allow
}

test_missing_mfa_denied if {
	i := json.patch(base_input, [{"op": "replace", "path": "/subject/mfa", "value": false}])
	d := authz.decision with input as i
	not d.allow
}

test_unmanaged_device_denied if {
	i := json.patch(base_input, [{"op": "replace", "path": "/device/managed", "value": false}])
	d := authz.decision with input as i
	not d.allow
}

test_low_posture_denied if {
	i := json.patch(base_input, [{"op": "replace", "path": "/device/posture_score", "value": 50}])
	d := authz.decision with input as i
	not d.allow
}

test_wrong_role_denied if {
	i := json.patch(base_input, [{"op": "replace", "path": "/subject/role", "value": "contractor"}])
	d := authz.decision with input as i
	not d.allow # contractor not in crown-jewels-api matrix
}

test_high_sensitivity_requires_encryption if {
	i := json.patch(base_input, [{"op": "replace", "path": "/device/disk_encrypted", "value": false}])
	d := authz.decision with input as i
	not d.allow
}

test_contractor_allowed_on_internal_web if {
	i := json.patch(base_input, [
		{"op": "replace", "path": "/subject/role", "value": "contractor"},
		{"op": "replace", "path": "/resource/app", "value": "internal-web"},
		{"op": "replace", "path": "/resource/sensitivity", "value": "low"},
	])
	d := authz.decision with input as i
	d.allow
}

test_contractor_gets_readonly_obligation if {
	i := json.patch(base_input, [
		{"op": "replace", "path": "/subject/role", "value": "contractor"},
		{"op": "replace", "path": "/resource/app", "value": "internal-web"},
		{"op": "replace", "path": "/resource/sensitivity", "value": "low"},
	])
	d := authz.decision with input as i
	"read-only" in d.obligations
}
