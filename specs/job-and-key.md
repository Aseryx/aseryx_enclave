# Claiming a job and getting its key

One container runs one job inside an AMD SEV-SNP confidential container and
exits.

## Claim

### Requirement: The container starts with no job data

The harness SHALL generate fresh keys, attest them, take the job the API assigns
and attest the same keys again with the job ID.

#### Scenario: Attestation fails

- WHEN the first attestation fails
- THEN the API is never called

#### Scenario: Claim refused

- WHEN the API refuses the claim
- THEN the job ends with nothing posted

## Consent

### Requirement: Inputs must agree with the signed consent

The harness SHALL refuse, before any key is released, inputs, checks, a label
choice or a manifest that disagree with the consent.

#### Scenario: Other checks

- WHEN the checks are not the signed ones, or in another order
- THEN the job is refused

#### Scenario: Another dataset

- WHEN the manifest is for another token or dataset
- THEN it is refused

### Requirement: The chain is read from agreeing endpoints

A dataset SHALL be taken from the registry only when at least two endpoints answer
and agree, and it is registered and not dropped.

#### Scenario: Endpoints differ

- WHEN they disagree
- THEN the job is refused

### Requirement: Settings are part of the attested policy

The harness SHALL refuse to start on a missing or malformed setting, without
printing its value, or when the engine pin is not the linked library's hash.

#### Scenario: Missing setting

- WHEN a required setting is missing
- THEN it exits 2 and names it
