# Intent: EC2 instances must use an AMI from an approved allowlist.
# Reference: Snyk Labs APPROVED_AMIS rule.
# Clean-room implementation for the Vulnesis CLI input model.

package vulnetix.rules.snyk_approved_amis

import rego.v1

import data.vulnetix.snyk_labs.helpers

metadata := {
	"id": "SNYK-LABS-AMI-001",
	"name": "EC2 instance is using an unapproved AMI",
	"description": "Each `aws_instance` AMI must be in an allowlist. Fork and tailor the `_approved_amis` set for your environment. Template: ships with an empty `_approved_amis` and reports nothing until you fork the pack and fill it in.",
	"help_uri": "https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIs.html",
	"languages": ["terraform"],
	"severity": "high",
	"level": "error",
	"kind": "iac",
	"cwe": [1357],
	"capec": [],
	"attack_technique": [],
	"cvssv4": "",
	"cwss": "",
	"tags": ["template", "aws", "ec2", "ami", "terraform"],
}

# TEMPLATE: tailor before use. Upstream shipped sample values here
# (ami-00c39f71452c08778 and three more) that describe no real environment, so every
# repository scanned with this pack's default branch was flagged. The value
# now ships empty and the rule reports nothing until you fork this pack and
# fill it in with your organisation's own values.
_approved_amis := set()

findings contains finding if {
	count(_approved_amis) > 0
	some path, content in input.file_contents
	helpers.is_tf(path)
	some block in helpers.resource_blocks(content, "aws_instance")
	ami_match := regex.find_n(`ami\s*=\s*"([^"]+)"`, block, 1)
	count(ami_match) > 0
	ami := trim(regex.replace(ami_match[0], `ami\s*=\s*"|"`, ""), `"`)
	not _approved_amis[ami]
	offset := indexof(content, block)
	finding := {
		"rule_id": metadata.id,
		"message": sprintf("aws_instance uses unapproved AMI %q.", [ami]),
		"artifact_uri": path,
		"severity": "high",
		"level": "error",
		"start_line": helpers.line_of(content, offset),
		"snippet": ami_match[0],
	}
}
