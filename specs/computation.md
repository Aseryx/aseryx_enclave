# Computing over the data

The harness decrypts inside the container and feeds the pinned engine.

### Requirement: Only ciphertext reaches the disk

Chunks SHALL be fetched over HTTPS, kept encrypted and decrypted as they are fed,
and the plaintext hash SHALL equal the registered one after each pass.

#### Scenario: Altered chunk

- WHEN a chunk is altered, missing or of the wrong size
- THEN the job fails

#### Scenario: Hash differs

- WHEN the fed bytes do not hash to the registered value
- THEN the job is refused

### Requirement: A job ends within its limits

A dataset the disk cannot hold SHALL end the job before any fetch, and an engine
run has a deadline after which it is stopped.

#### Scenario: No room

- WHEN the disk is too small
- THEN no chunk is fetched

### Requirement: Proofs use pinned circuits

The harness SHALL prove only with artifacts that hash to their pins and check its
own proof against the verification key.

#### Scenario: Other artifact

- WHEN a file differs from its pin
- THEN nothing is proved

### Requirement: An assessment carries both layers

An assessment SHALL give readiness, the label, the hashes, the proof and predictive
signal on a sample key the job draws at random.

#### Scenario: Two jobs

- WHEN two assessments run
- THEN their sample keys differ

#### Scenario: Refused target

- WHEN the engine refuses the named column
- THEN the job ends as `label_refused`

### Requirement: A dispute checks the consented evidence

A dispute SHALL open only the evidence key, check the file and label against their
consented hashes, then rerun the label or the threshold count.

#### Scenario: Other file

- WHEN the evidence is not the consented file
- THEN the job ends as `evidence_mismatch`
