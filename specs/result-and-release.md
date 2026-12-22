# Results and releases

## Results

### Requirement: Only a signed result and metrics leave

The harness SHALL post a canonical result with exactly the agreed fields and a
metrics object, each signed by the attested result key.

#### Scenario: Result posted

- WHEN a job succeeds
- THEN the signature verifies for that result only

### Requirement: A failure is one code

A failed job SHALL post an error code signed, with no data and no text from the
file.

#### Scenario: Failure

- WHEN any step fails
- THEN only its code and metrics are posted

#### Scenario: Long job

- WHEN the job outlasts its token
- THEN a fresh token is used to post

## Releases

### Requirement: The image is reproducible

The image SHALL be built twice with the same digest before it is published.

#### Scenario: Digests differ

- WHEN the two builds differ
- THEN the workflow fails

### Requirement: The policy is the workload identity

The production policy SHALL anchor every pattern rule and give one hash at every
size and run.

#### Scenario: Unanchored rule

- WHEN a pattern could match part of a value
- THEN it is wrapped so only the whole value matches
