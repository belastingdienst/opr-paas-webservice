# Overview

The Paas webservice is a Go HTTP service for encrypting secrets for a Paas and, when private keys are available, checking whether a Paas's secrets can be decrypted. The resulting ciphertext is bound to the Paas name. It is a separate component of the [Paas operator](https://belastingdienst.github.io/opr-paas/); it does not itself reconcile Paas resources.

- [Administrator guide](../administrators-guide/index.md): keys, configuration and deployment.
- [User guide](../user-guide/index.md): API requests and responses.
- [Developer guide](../development-guide/index.md): local development and documentation.

For how the operator uses encrypted secrets, see its [secrets concepts](https://github.com/belastingdienst/opr-paas/blob/main/docs/overview/core_concepts/secrets.md) and [secrets user guide](https://github.com/belastingdienst/opr-paas/blob/main/docs/user-guide/02_secrets.md).
