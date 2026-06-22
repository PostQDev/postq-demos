# postq-demos

Self-contained, deliberately scoped demos for the PostQ platform. Each
subdirectory is an independent, runnable lab.

| Demo | What it shows |
|---|---|
| [postq-sidechannel-lab/](postq-sidechannel-lab/) | A safe, controlled **timing side-channel leak** in a PQC (ML-KEM-themed) service wrapper, an attack that recovers a demo wrapper key from latency alone, and a hardened version that removes the leak. Deployable to Azure Container Apps. |

## Safety boundary

These demos are intentionally vulnerable **lab services that you own and run
yourself**. They do **not** attack Azure, Azure Key Vault, Entra ID, ML-KEM, or
any real or third-party service, and they never break a cryptographic algorithm.
Each demo only ever targets its own local or user-deployed endpoint. See each
demo's `README.md` for exact scope and disclaimers.
